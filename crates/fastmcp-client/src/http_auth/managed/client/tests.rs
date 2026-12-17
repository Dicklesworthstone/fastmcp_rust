//! The real managed login and native HTTP client, with an in-process TLS peer.
//! Timer mutation below changes only the scheduled renewal instant; token
//! responses, single-flight renewal, discovery and MCP calls use production APIs.

use super::*;
use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Instant;

use crate::http_auth::managed::OAuthSessionPolicy;
use crate::http_auth::oauth::{OAuthClient, OAuthClientConfiguration, OAuthError};
use crate::http_executor::ModernHttpExtensionEvent;
use crate::{ClientProtocolPlan, ReverseRequestHandlers};
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
use asupersync::tls::{Certificate, CertificateChain, PrivateKey, TlsAcceptor, TlsAcceptorBuilder};
use fastmcp_core::McpError;
use fastmcp_protocol::extensions::{
    ClientExtensionDiscovery, ExtensionDescriptor, ExtensionDescriptorRegistry, ExtensionDirection,
    ExtensionFallbackPolicy, ExtensionHttpEraDisposition, ExtensionMethodDescriptor,
    ExtensionNegotiationError, ExtensionNegotiationResolver, ExtensionNotificationDescriptor,
    ExtensionSettings, ExtensionSettingsSchema, NotificationActivationProofDescriptor,
    NotificationActivationProofLocation,
};
use fastmcp_protocol::{ExtensionId, FINAL_PROTOCOL_VERSION, FinalCoreResult};
use serde_json::json;

// TEST ONLY: the same private CA as tests/oauth_managed.rs, valid 2020-2049.
const ROOT: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";
const LEAF: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBjjCCATSgAwIBAgICA+owCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABPPKylLna9VpWAlpshHBhSsQHNOv3BaEGX4HSBhHiBVel0ce+qfHF15O\n0T63Zlp7TtxlMdEY+rPpgioSFDQVadijYzBhMAwGA1UdEwEB/wQCMAAwLAYDVR0R\nBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQM\nMAoGCCsGAQUFBwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA\n6qrAr2qp/t6K62T9Et2mUU/zfd4kJb+ekyoAim1yTFcCICb6SdVY2fg15/SXf0vE\nIvYelqtTk8FQInCEcIxvfF3m\n-----END CERTIFICATE-----\n";
const KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcCe44IBKhbw+D/s7\nBjDHOOV0g+EoxFno7VJGKhJeer2hRANCAATzyspS52vVaVgJabIRwYUrEBzTr9wW\nhBl+B0gYR4gVXpdHHvqnxxdeTtE+t2Zae07cZTHRGPqz6YIqEhQ0FWnY\n-----END PRIVATE KEY-----\n";
type TlsStream = asupersync::tls::TlsStream<TcpStream>;

fn url(value: &str) -> CanonicalHttpUrl {
    CanonicalHttpUrl::parse(value).unwrap()
}
fn root() -> Certificate {
    Certificate::from_pem(ROOT).unwrap().remove(0)
}

fn builder(resource: CanonicalHttpUrl) -> ClientBuilder {
    ClientBuilder::new().protocol_plan(
        ClientProtocolPlan::http(
            ProtocolPolicy::ModernOnly,
            Some(resource),
            None,
            None,
            "managed-test-owner".into(),
            "managed-test-trust".into(),
            "native-http".into(),
            0,
            0,
            0,
        )
        .unwrap(),
    )
}

fn run(future: impl Future<Output = ()>) {
    RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().unwrap())
        .blocking_threads(0, 8)
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            // A fixture runaway guard, not a protocol latency assertion.
            asupersync::time::timeout_at(cx.now().saturating_add_nanos(120_000_000_000), future)
                .await
                .expect("managed HTTP fixture must settle");
        });
}

fn pair<L: Future, R: Future>(left: L, right: R) -> impl Future<Output = (L::Output, R::Output)> {
    let mut left = Box::pin(left);
    let mut right = Box::pin(right);
    let mut l = None;
    let mut r = None;
    poll_fn(move |cx| {
        if l.is_none()
            && let Poll::Ready(value) = left.as_mut().poll(cx)
        {
            l = Some(value);
        }
        if r.is_none()
            && let Poll::Ready(value) = right.as_mut().poll(cx)
        {
            r = Some(value);
        }
        if l.is_some() && r.is_some() {
            Poll::Ready((l.take().unwrap(), r.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

fn decode(text: &str) -> String {
    let mut output = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        output.push(match byte {
            b'+' => b' ',
            b'%' => {
                let a = char::from(bytes.next().unwrap()).to_digit(16).unwrap();
                let b = char::from(bytes.next().unwrap()).to_digit(16).unwrap();
                u8::try_from(a * 16 + b).unwrap()
            }
            byte => byte,
        });
    }
    String::from_utf8(output).unwrap()
}

fn form(text: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    for field in text.split('&') {
        let (name, value) = field.split_once('=').unwrap();
        assert!(fields.insert(decode(name), decode(value)).is_none());
    }
    fields
}

async fn callback(authorization: CanonicalHttpUrl, issuer: String) -> Result<(), OAuthError> {
    let fields = form(authorization.query().unwrap());
    assert_eq!(fields["code_challenge_method"], "S256");
    let redirect = url(&fields["redirect_uri"]);
    // Owned: TcpStream::connect is `A: ToSocketAddrs + Send + 'static`, so a
    // borrow of the local `redirect` cannot satisfy it (E0597).
    let authority = redirect
        .as_str()
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let mut stream = TcpStream::connect(authority.clone())
        .await
        .map_err(|_| OAuthError::TransportFailed)?;
    stream.write_all(format!(
        "GET /oauth/callback?code=fixture-code&state={}&iss={} HTTP/1.1\r\nHost: {authority}\r\n\r\n",
        encode(&fields["state"]), encode(&issuer),
    ).as_bytes()).await.map_err(|_| OAuthError::TransportFailed)?;
    // Native authorize owns callback receipt; the launcher must return first.
    Ok(())
}

struct Request {
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read<IO: AsyncRead + Unpin>(stream: &mut IO) -> Request {
    let mut wire = Vec::new();
    let mut buffer = [0_u8; 2048];
    let end = loop {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0 && wire.len() + count <= 128 * 1024);
        wire.extend_from_slice(&buffer[..count]);
        if let Some(at) = wire.windows(4).position(|b| b == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = std::str::from_utf8(&wire[..end]).unwrap();
    let mut lines = head.split("\r\n");
    let request: Vec<_> = lines.next().unwrap().split(' ').collect();
    assert_eq!(request[0], "POST");
    let target = request[1].to_owned();
    assert_eq!(request[2], "HTTP/1.1");
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').unwrap();
        assert!(
            headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                .is_none()
        );
    }
    let length = headers["content-length"].parse::<usize>().unwrap();
    assert!(end + length <= 128 * 1024);
    while wire.len() < end + length {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0 && wire.len() + count <= 128 * 1024);
        wire.extend_from_slice(&buffer[..count]);
    }
    assert_eq!(wire.len(), end + length);
    Request {
        target,
        headers,
        body: wire[end..].to_vec(),
    }
}

async fn reply(stream: &mut TlsStream, status: u16, value: Value) {
    let body = serde_json::to_vec(&value).unwrap();
    stream.write_all(format!(
        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len(),
    ).as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.shutdown().await.unwrap();
}

struct Peer {
    listener: TcpListener,
    tls: TlsAcceptor,
}

impl Peer {
    async fn new() -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            tls: TlsAcceptorBuilder::new(
                CertificateChain::from_pem(LEAF).unwrap(),
                PrivateKey::from_pem(KEY).unwrap(),
            )
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .build()
            .unwrap(),
        }
    }
    fn origin(&self) -> String {
        format!("https://{}", self.listener.local_addr().unwrap())
    }
    fn resource(&self) -> CanonicalHttpUrl {
        url(&format!("{}/mcp", self.origin()))
    }
    fn client_builder(&self) -> ClientBuilder {
        builder(self.resource())
            .http_resource_root_certificate(self.resource(), root())
            .unwrap()
    }
    async fn next(&self) -> (TlsStream, Request) {
        let (tcp, _) = self.listener.accept().await.unwrap();
        let mut tls = self.tls.accept(tcp).await.unwrap();
        let request = read(&mut tls).await;
        (tls, request)
    }
    async fn token(&self, grant_type: &str, second: bool) {
        let (mut stream, request) = self.next().await;
        assert_eq!(request.target, "/token");
        for name in ["authorization", "cookie", "referer"] {
            assert!(!request.headers.contains_key(name));
        }
        let fields = form(std::str::from_utf8(&request.body).unwrap());
        assert_eq!(fields["grant_type"], grant_type);
        assert_eq!(fields["resource"], self.resource().as_str());
        assert_eq!(fields["client_id"], "native-client");
        if second {
            assert_eq!(fields["refresh_token"], "refresh-one");
            assert!(!fields.contains_key("code"));
        } else {
            assert_eq!(fields["code"], "fixture-code");
            assert_eq!(fields["code_verifier"].len(), 64);
        }
        reply(&mut stream, 200, token_result(second)).await;
    }
    async fn login(&self, cx: &Cx) -> ManagedOAuthSession {
        let client = OAuthClient::new(
            OAuthClientConfiguration::from_trusted_endpoints(
                self.origin(),
                url(&format!("{}/authorize", self.origin())),
                url(&format!("{}/token", self.origin())),
                self.resource(),
                "native-client",
                vec!["read".into(), "write".into()],
            )
            .unwrap()
            .with_extra_root_certificate(root())
            .unwrap()
            .with_authorization_timeout(Duration::from_secs(90))
            .unwrap(),
        );
        // Boxed in the fixture that owns it: this `pair` is the root for all
        // thirteen `peer.login(&cx)` await sites in this module, so one box
        // here removes the bytes instead of relocating them thirteen times.
        // Same fix as the sibling fixture in tests/managed_http_client.rs.
        let (session, ()) = Box::pin(pair(
            ManagedOAuthSession::authorize(
                cx,
                client,
                OAuthSessionPolicy::default(),
                |authorization| callback(authorization, self.origin()),
            ),
            self.token("authorization_code", false),
        ))
        .await;
        session.unwrap()
    }
    async fn mcp_request(
        &self,
        method: &str,
        token: &str,
    ) -> (TlsStream, Value, BTreeMap<String, String>) {
        let (stream, request) = self.next().await;
        assert_eq!(request.target, "/mcp");
        assert_eq!(request.headers["authorization"], format!("Bearer {token}"));
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["method"], method);
        assert_eq!(
            body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            FINAL_PROTOCOL_VERSION
        );
        (stream, body, request.headers)
    }
    async fn mcp(&self, method: &str, token: &str, result: Value) {
        let (mut stream, body, _) = self.mcp_request(method, token).await;
        reply(
            &mut stream,
            200,
            json!({"jsonrpc":"2.0","id":body["id"],"result":result}),
        )
        .await;
    }
    async fn discovery(&self, token: &str) {
        self.mcp("server/discover", token, discovery()).await;
    }
    async fn catalog(&self, token: &str, name: &str) {
        self.mcp("tools/list", token, catalog(name)).await;
    }
    async fn no_more(&self, cx: &Cx) {
        assert!(
            asupersync::time::timeout_at(
                cx.now().saturating_add_nanos(100_000_000),
                self.listener.accept(),
            )
            .await
            .is_err(),
            "unexpected discovery, refresh, or replay"
        );
    }
}

fn token_result(second: bool) -> Value {
    json!({"access_token":if second {"access-two"} else {"access-one"},
        "token_type":"Bearer", "expires_in":3600,
        "refresh_token":if second {"refresh-two"} else {"refresh-one"},
        "scope":if second {"read"} else {"read write"}})
}
fn discovery() -> Value {
    json!({"resultType":"complete", "supportedVersions":[FINAL_PROTOCOL_VERSION],
        "capabilities":{"tools":{},"resources":{},"prompts":{}},
        "_meta":{"io.modelcontextprotocol/serverInfo":{"name":"managed-peer","version":"1"}},
        "ttlMs":0,"cacheScope":"private"})
}
fn catalog(name: &str) -> Value {
    json!({"resultType":"complete", "ttlMs":60000,"cacheScope":"private",
        "tools":[{"name":name,"inputSchema":{"type":"object"}}]})
}
fn complete() -> Value {
    json!({"resultType":"complete","content":[{"type":"text","text":"done"}],"isError":false})
}
fn input_required() -> Value {
    json!({"resultType":"input_required","requestState":"bound-state",
        "inputRequests":{"roots":{"method":"roots/list"}}})
}
fn force_renewal(session: &ManagedOAuthSession) {
    let mut state = session.inner.state.try_lock_owned().unwrap();
    state.as_mut().unwrap().renew_after = Instant::now();
}
fn assert_catalog(value: CoreResult, name: &str) {
    let CoreResult::Final(FinalCoreResult::ToolsList { result, .. }) = value else {
        panic!("expected final catalog");
    };
    assert_eq!(result.payload.tools.len(), 1);
    assert_eq!(result.payload.tools[0].name, name);
}
async fn warmup(cx: &Cx, peer: &Peer, client: &mut ManagedHttpClient) {
    let (listed, ()) = pair(client.list_tools(cx, None), async {
        peer.discovery("access-one").await;
        peer.catalog("access-one", "lookup").await;
    })
    .await;
    assert_catalog(listed.unwrap(), "lookup");
}

#[test]
fn managed_discovery_renews_its_grant_and_withholds_cancelled_or_revoked_cache() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        let (first, ()) = pair(client.server_discovery(&cx), peer.discovery("access-one")).await;
        assert_eq!(first.unwrap().server_info().unwrap().name, "managed-peer");
        assert_eq!(client.cached_credential_generation(), Some(1));
        let cached = client.server_discovery(&cx).await.unwrap();
        assert_eq!(cached.server_info().unwrap().name, "managed-peer");
        peer.no_more(&cx).await;

        force_renewal(&session);
        let (renewed, ()) = pair(client.server_discovery(&cx), async {
            peer.token("refresh_token", true).await;
            let mut changed = discovery();
            changed["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] = json!("renewed-peer");
            peer.mcp("server/discover", "access-two", changed).await;
        })
        .await;
        assert_eq!(renewed.unwrap().server_info().unwrap().name, "renewed-peer");
        assert_eq!(client.cached_credential_generation(), Some(2));

        let cancellation = McpRequestCancellation::new();
        cancellation.cancel();
        assert!(matches!(
            client
                .server_discovery_with_cancellation(&cx, &cancellation)
                .await,
            Err(ManagedHttpClientError::Session(
                OAuthSessionError::Cancelled
            ))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        let (again, ()) = pair(client.server_discovery(&cx), peer.discovery("access-two")).await;
        assert_eq!(again.unwrap().server_info().unwrap().name, "managed-peer");
        session.close();
        assert!(matches!(
            client.server_discovery(&cx).await,
            Err(ManagedHttpClientError::Session(OAuthSessionError::Closed))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        peer.no_more(&cx).await;
    });
}

#[cfg(all(not(target_arch = "wasm32"), feature = "enterprise-auth"))]
#[test]
fn enterprise_http_public_builder_stamps_every_request_and_observes_owner_revocation() {
    use crate::HttpClientError;
    use crate::http_auth::enterprise::http::ENTERPRISE_AUTHORIZATION_EXTENSION_ID;
    use crate::http_auth::enterprise::response::tests::http_policy_credential_for_test;
    use crate::http_executor::{
        ClientHttpConnectionError, ModernHttpClientError, ModernHttpExecutorError,
    };

    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let (owner, credential) = http_policy_credential_for_test(&peer.resource());
        drop(credential.clone());
        for settings in [Value::Null, json!(true), json!({"enabled":true})] {
            let refused = peer
                .client_builder()
                .capabilities(fastmcp_protocol::ClientCapabilities {
                    extensions: Some(BTreeMap::from([(
                        ENTERPRISE_AUTHORIZATION_EXTENSION_ID.to_owned(),
                        settings,
                    )])),
                    ..fastmcp_protocol::ClientCapabilities::default()
                })
                .http_bearer_credential(credential.clone())
                .connect_http_client_with_cx(&cx)
                .await;
            assert!(
                matches!(
                    refused,
                    Err(HttpClientError::Connection(
                        ClientHttpConnectionError::Modern(ModernHttpClientError::Executor(
                            ModernHttpExecutorError::InvalidRequestMetadata
                        ))
                    ))
                ),
                "malformed builder settings cannot be repaired into activation"
            );
        }
        peer.no_more(&cx).await;
        let assert_declaration = |body: &Value,
                                  headers: &BTreeMap<String, String>,
                                  method: &str| {
            assert_eq!(
                body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                    [ENTERPRISE_AUTHORIZATION_EXTENSION_ID],
                json!({})
            );
            assert_eq!(
                body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                    ["com.example/preserved"],
                json!({"mode":"read"})
            );
            assert_eq!(headers["mcp-method"], method);
            assert_eq!(headers["mcp-protocol-version"], FINAL_PROTOCOL_VERSION);
        };
        let (client, ()) = Box::pin(pair(
            peer.client_builder()
                .capabilities(fastmcp_protocol::ClientCapabilities {
                    extensions: Some(BTreeMap::from([(
                        "com.example/preserved".to_owned(),
                        json!({"mode":"read"}),
                    )])),
                    ..fastmcp_protocol::ClientCapabilities::default()
                })
                .http_bearer_credential(credential)
                .connect_http_client_with_cx(&cx),
            async {
                let (mut stream, request, headers) = peer
                    .mcp_request("server/discover", "enterprise-http-secret")
                    .await;
                assert_declaration(&request, &headers, "server/discover");
                // EMA is an authorization overlay: this server does not
                // advertise an EMA RPC descriptor or any extension at all.
                reply(
                    &mut stream,
                    200,
                    json!({"jsonrpc":"2.0","id":request["id"],"result":discovery()}),
                )
                .await;
            },
        ))
        .await;
        let mut client = client.unwrap();
        for capabilities in [
            json!(null),
            json!({"extensions":null}),
            json!({"extensions":{ENTERPRISE_AUTHORIZATION_EXTENSION_ID:null}}),
            json!({"extensions":{ENTERPRISE_AUTHORIZATION_EXTENSION_ID:{"enabled":true}}}),
        ] {
            let refused = client
                .request_final_core(
                    &cx,
                    "tools/list",
                    json!({"_meta":{"io.modelcontextprotocol/clientCapabilities":capabilities}}),
                )
                .await;
            assert!(
                refused.is_err(),
                "malformed caller settings cannot be repaired into activation"
            );
        }
        peer.no_more(&cx).await;
        let (listed, ()) = Box::pin(pair(client.list_tools(&cx, None), async {
            let (mut stream, request, headers) = peer
                .mcp_request("tools/list", "enterprise-http-secret")
                .await;
            assert_declaration(&request, &headers, "tools/list");
            reply(
                &mut stream,
                200,
                json!({"jsonrpc":"2.0","id":request["id"],"result":catalog("enterprise-lookup")}),
            )
            .await;
        }))
        .await;
        assert_catalog(listed.unwrap(), "enterprise-lookup");
        owner.revoke();
        assert!(
            client.list_tools(&cx, None).await.is_err(),
            "a cached catalog cannot preserve a revoked enterprise policy"
        );
        let refused = client.list_resources(&cx, None).await.unwrap_err();
        assert!(
            refused.to_string().contains("credential"),
            "policy revocation must produce an authorization failure: {refused}"
        );
        peer.no_more(&cx).await;
    });
}

#[cfg(all(not(target_arch = "wasm32"), feature = "enterprise-auth"))]
#[test]
fn durable_saml_http_public_builder_stamps_requests_and_fences_cached_results() {
    use crate::HttpClientError;
    use crate::http_auth::enterprise::http::ENTERPRISE_AUTHORIZATION_EXTENSION_ID;
    use crate::http_auth::enterprise::saml::tests::http_saml_exchange_credential_for_test;
    use crate::http_executor::{
        ClientHttpConnectionError, ModernHttpClientError, ModernHttpExecutorError,
    };

    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let quarantined =
            http_saml_exchange_credential_for_test(&cx, &peer.resource(), "_native_saml_restore")
                .await;
        let revoked =
            http_saml_exchange_credential_for_test(&cx, &peer.resource(), "_native_saml_policy")
                .await;
        let independent = http_saml_exchange_credential_for_test(
            &cx,
            &peer.resource(),
            "_native_saml_independent",
        )
        .await;

        for settings in [json!(null), json!(true), json!({"enabled":true})] {
            let refused = peer
                .client_builder()
                .capabilities(fastmcp_protocol::ClientCapabilities {
                    extensions: Some(BTreeMap::from([(
                        ENTERPRISE_AUTHORIZATION_EXTENSION_ID.to_owned(),
                        settings,
                    )])),
                    ..fastmcp_protocol::ClientCapabilities::default()
                })
                .http_bearer_credential(quarantined.credential())
                .connect_http_client_with_cx(&cx)
                .await;
            assert!(matches!(
                refused,
                Err(HttpClientError::Connection(
                    ClientHttpConnectionError::Modern(ModernHttpClientError::Executor(
                        ModernHttpExecutorError::InvalidRequestMetadata
                    ))
                ))
            ));
        }
        peer.no_more(&cx).await;

        let assert_declaration = |body: &Value,
                                  headers: &BTreeMap<String, String>,
                                  method: &str| {
            assert_eq!(
                body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                    [ENTERPRISE_AUTHORIZATION_EXTENSION_ID],
                json!({}),
            );
            assert_eq!(
                body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                    ["com.example/preserved"],
                json!({"mode":"read"}),
            );
            assert_eq!(headers["mcp-method"], method);
            assert_eq!(headers["mcp-protocol-version"], FINAL_PROTOCOL_VERSION);
        };
        let mut clients = Vec::new();
        for (fixture, name) in [
            (&quarantined, "saml-restore"),
            (&revoked, "saml-policy"),
            (&independent, "saml-independent"),
        ] {
            drop(fixture.credential());
            let (client, ()) = Box::pin(pair(
                peer.client_builder()
                    .capabilities(fastmcp_protocol::ClientCapabilities {
                        extensions: Some(BTreeMap::from([(
                            "com.example/preserved".to_owned(),
                            json!({"mode":"read"}),
                        )])),
                        ..fastmcp_protocol::ClientCapabilities::default()
                    })
                    .http_bearer_credential(fixture.credential())
                    .connect_http_client_with_cx(&cx),
                async {
                    let (mut stream, request, headers) = peer
                        .mcp_request("server/discover", "saml-final-opaque-token")
                        .await;
                    assert_declaration(&request, &headers, "server/discover");
                    reply(
                        &mut stream,
                        200,
                        json!({"jsonrpc":"2.0","id":request["id"],"result":discovery()}),
                    )
                    .await;
                },
            ))
            .await;
            let mut client = client.unwrap();
            let (listed, ()) = Box::pin(pair(client.list_tools(&cx, None), async {
                let (mut stream, request, headers) = peer
                    .mcp_request("tools/list", "saml-final-opaque-token")
                    .await;
                assert_declaration(&request, &headers, "tools/list");
                reply(
                    &mut stream,
                    200,
                    json!({"jsonrpc":"2.0","id":request["id"],"result":catalog(name)}),
                )
                .await;
            }))
            .await;
            assert_catalog(listed.unwrap(), name);
            assert_eq!(client.final_result_cache_stats().fills, 1);
            assert_catalog(client.list_tools(&cx, None).await.unwrap(), name);
            assert_eq!(client.final_result_cache_stats().hits, 1);
            clients.push(client);
        }
        for capabilities in [
            json!(null),
            json!({"extensions":null}),
            json!({"extensions":{ENTERPRISE_AUTHORIZATION_EXTENSION_ID:{"enabled":true}}}),
        ] {
            assert!(
                clients[0]
                    .request_final_core(
                        &cx,
                        "tools/list",
                        json!({"_meta":{"io.modelcontextprotocol/clientCapabilities":capabilities}}),
                    )
                    .await
                    .is_err()
            );
        }
        peer.no_more(&cx).await;

        quarantined.quarantine(&cx).await;
        revoked.revoke();
        for client in &mut clients[..2] {
            let cached = client.list_tools(&cx, None).await.unwrap_err();
            assert!(matches!(
                cached,
                HttpClientError::Connection(ClientHttpConnectionError::Modern(
                    ModernHttpClientError::Executor(ModernHttpExecutorError::CredentialUnavailable)
                ))
            ));
            assert_eq!(client.final_result_cache_stats().hits, 1);
            let fresh = client.list_resources(&cx, None).await.unwrap_err();
            assert!(matches!(
                fresh,
                HttpClientError::Connection(ClientHttpConnectionError::Modern(
                    ModernHttpClientError::Executor(ModernHttpExecutorError::CredentialUnavailable)
                ))
            ));
        }
        peer.no_more(&cx).await;
        assert_catalog(
            clients[2].list_tools(&cx, None).await.unwrap(),
            "saml-independent",
        );
        assert_eq!(clients[2].final_result_cache_stats().hits, 2);
        let (resources, ()) = Box::pin(pair(clients[2].list_resources(&cx, None), async {
            let (mut stream, request, headers) = peer
                .mcp_request("resources/list", "saml-final-opaque-token")
                .await;
            assert_declaration(&request, &headers, "resources/list");
            reply(
                &mut stream,
                200,
                json!({"jsonrpc":"2.0","id":request["id"],"result":{
                    "resultType":"complete","resources":[],"ttlMs":0,"cacheScope":"private"
                }}),
            )
            .await;
        }))
        .await;
        assert!(
            resources.is_ok(),
            "an independent SAML owner must remain usable after both fences"
        );
        peer.no_more(&cx).await;
    });
}

#[cfg(all(not(target_arch = "wasm32"), feature = "enterprise-auth"))]
#[test]
fn enterprise_exchange_bearer_conversion_fences_public_http_cache_after_quarantine() {
    use crate::HttpClientError;
    use crate::http_auth::enterprise::http::ENTERPRISE_AUTHORIZATION_EXTENSION_ID;
    use crate::http_auth::enterprise::response::tests::http_exchange_credential_for_test;
    use crate::http_executor::{
        ClientHttpConnectionError, ModernHttpClientError, ModernHttpExecutorError,
    };

    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let primary = http_exchange_credential_for_test(&cx, &peer.resource()).await;
        let independent = http_exchange_credential_for_test(&cx, &peer.resource()).await;
        let mut clients = Vec::new();

        for (fixture, name) in [(&primary, "primary"), (&independent, "independent")] {
            let (client, ()) = Box::pin(pair(
                peer.client_builder()
                    .http_bearer_credential(fixture.credential())
                    .connect_http_client_with_cx(&cx),
                async {
                    let (mut stream, request, _) = peer
                        .mcp_request("server/discover", "final-opaque-token")
                        .await;
                    assert!(
                        request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]
                            ["extensions"]
                            .get(ENTERPRISE_AUTHORIZATION_EXTENSION_ID)
                            .is_none(),
                        "the lower-level grant must not acquire a policy-owned declaration"
                    );
                    reply(
                        &mut stream,
                        200,
                        json!({"jsonrpc":"2.0","id":request["id"],"result":discovery()}),
                    )
                    .await;
                },
            ))
            .await;
            let mut client = client.unwrap();
            let (listed, ()) = Box::pin(pair(
                client.list_tools(&cx, None),
                peer.catalog("final-opaque-token", name),
            ))
            .await;
            assert_catalog(listed.unwrap(), name);
            assert_eq!(client.final_result_cache_stats().fills, 1);
            assert_catalog(client.list_tools(&cx, None).await.unwrap(), name);
            assert_eq!(client.final_result_cache_stats().hits, 1);
            clients.push(client);
        }
        peer.no_more(&cx).await;

        primary.quarantine(&cx).await;
        let refused = clients[0].list_tools(&cx, None).await.unwrap_err();
        assert!(matches!(
            refused,
            HttpClientError::Connection(ClientHttpConnectionError::Modern(
                ModernHttpClientError::Executor(ModernHttpExecutorError::CredentialUnavailable)
            ))
        ));
        assert_eq!(
            clients[0].final_result_cache_stats().hits,
            1,
            "restore quarantine must be checked before a warm result is returned"
        );

        assert_catalog(
            clients[1].list_tools(&cx, None).await.unwrap(),
            "independent",
        );
        assert_eq!(clients[1].final_result_cache_stats().hits, 2);
        let (resources, ()) = Box::pin(pair(clients[1].list_resources(&cx, None), async {
            peer.mcp(
                "resources/list",
                "final-opaque-token",
                json!({"resultType":"complete","resources":[],"ttlMs":0,"cacheScope":"private"}),
            )
            .await;
        }))
        .await;
        assert!(
            resources.is_ok(),
            "the independent grant must still authorize a fresh POST"
        );
        peer.no_more(&cx).await;
    });
}

fn managed_extension_builder(peer: &Peer) -> (ExtensionId, ClientBuilder, Arc<AtomicUsize>) {
    let id = ExtensionId::parse("com.example/raw").unwrap();
    let descriptor = ExtensionDescriptor {
        id: id.clone(),
        client_settings: ExtensionSettingsSchema {
            schema_id: "managed-client-v1".into(),
            codec_id: "managed-client-v1".into(),
        },
        server_settings: ExtensionSettingsSchema {
            schema_id: "managed-server-v1".into(),
            codec_id: "managed-server-v1".into(),
        },
        resolver: ExtensionNegotiationResolver {
            id: "managed-settings-v1".into(),
            version: 1,
            fallback: ExtensionFallbackPolicy::RejectOneSided,
        },
        method: Some(ExtensionMethodDescriptor {
            name: "example/echo".into(),
            direction: ExtensionDirection::ClientToServer,
            http_era_disposition: Some(ExtensionHttpEraDisposition::ModernExclusive),
            legacy_fallback: false,
        }),
        notification: Some(ExtensionNotificationDescriptor {
            name: "example/events".into(),
            direction: ExtensionDirection::ClientToServer,
            activation_proof: Some(NotificationActivationProofDescriptor::SelfContained {
                location: NotificationActivationProofLocation::Metadata,
                key: "com.example/proof".into(),
            }),
        }),
        result_discriminator: Some("com.example/raw-result".into()),
        routing_headers: Vec::new(),
        stdio_correlation: None,
    };
    let mut other = descriptor.clone();
    other.id = ExtensionId::parse("com.example/other").unwrap();
    other.method.as_mut().unwrap().name = "example/other".into();
    other.notification = None;
    other.result_discriminator = Some("com.example/other-result".into());
    let settings = ExtensionSettings::new(json!({"mode":"raw"})).unwrap();
    let discovery = ClientExtensionDiscovery {
        extensions: BTreeMap::from([(id.clone(), settings.clone()), (other.id.clone(), settings)]),
    };
    let mut registry = ExtensionDescriptorRegistry::new();
    registry.register(descriptor).unwrap();
    registry.register(other).unwrap();
    let resolutions = Arc::new(AtomicUsize::new(0));
    let resolver_count = resolutions.clone();
    let builder = peer
        .client_builder()
        .extension_registry(registry, discovery, move || {
            let resolutions = resolver_count.clone();
            move |descriptor: &ExtensionDescriptor,
                  client: &ExtensionSettings,
                  server: &ExtensionSettings| {
                resolutions.fetch_add(1, Ordering::SeqCst);
                if client == server {
                    Ok(client.clone())
                } else {
                    Err(ExtensionNegotiationError::SettingsCompatibilityRejected(
                        descriptor.id.to_string(),
                    ))
                }
            }
        })
        .unwrap();
    (id, builder, resolutions)
}

fn extension_discovery(settings: Value) -> Value {
    let mut result = discovery();
    result["capabilities"]["extensions"] = json!({
        "com.example/raw": settings.clone(),
        "com.example/other": settings,
    });
    result
}

async fn extension_reply(stream: &mut TlsStream, content_type: &str, body: &str) {
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len(),
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(body.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

async fn extension_sse_chunk(stream: &mut TlsStream, message: &str) {
    let event = format!("data: {message}\n\n");
    stream
        .write_all(format!("{:x}\r\n{event}\r\n", event.len()).as_bytes())
        .await
        .unwrap();
    stream.flush().await.unwrap();
}

#[test]
fn policy_is_modern_only_exact_resource_and_finite_before_any_io() {
    let resource = url("https://resource.example/mcp");
    assert!(
        admit_builder(
            &builder(resource.clone()),
            &resource,
            Duration::from_secs(30)
        )
        .is_ok()
    );
    assert!(admit_builder(&ClientBuilder::new(), &resource, Duration::from_secs(30)).is_err());
    for target in [
        "https://other.example/mcp",
        "https://resource.example/other",
        "https://resource.example/mcp?q=1",
        "http://127.0.0.1/mcp",
    ] {
        assert!(admit_builder(&builder(url(target)), &resource, Duration::from_secs(30)).is_err());
    }
    for timeout in [Duration::ZERO, Duration::from_secs(901)] {
        assert!(admit_builder(&builder(resource.clone()), &resource, timeout).is_err());
    }
}

#[test]
fn diagnostics_keep_protocol_code_without_peer_messages_or_payloads() {
    let error = request_error(HttpClientError::CoreResult(McpError::invalid_request(
        "secret-canary",
    )));
    assert!(matches!(
        error,
        ManagedHttpClientError::Request {
            code: Some(McpErrorCode::InvalidRequest)
        }
    ));
    assert!(!format!("{error:?} {error}").contains("secret-canary"));
    let error = ManagedHttpClientError::Session(OAuthSessionError::OAuth(
        OAuthError::TokenEndpointRejected,
    ));
    assert_eq!(format!("{error:?}"), "ManagedHttpClientError::Session(..)");
}

#[test]
fn high_level_calls_reuse_one_grant_then_renew_and_discard_the_old_catalog() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        assert_eq!(client.cached_credential_generation(), Some(1));
        let (called, ()) = pair(
            client.call_tool(&cx, "lookup", json!({})),
            peer.mcp("tools/call", "access-one", complete()),
        )
        .await;
        assert!(called.is_ok()); // No second discovery while the grant is unchanged.
        force_renewal(&session);
        let (listed, ()) = pair(client.list_tools(&cx, None), async {
            peer.token("refresh_token", true).await;
            peer.discovery("access-two").await;
            peer.catalog("access-two", "narrowed-catalog").await;
        })
        .await;
        assert_catalog(listed.unwrap(), "narrowed-catalog");
        assert_eq!(client.cached_credential_generation(), Some(2));
        assert_eq!(
            session.credential(&cx).await.unwrap().scopes(),
            &["read".to_owned()]
        );
        peer.no_more(&cx).await;
    });
}

#[test]
fn stale_catalog_cursor_cannot_cross_a_credential_generation() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        assert!(matches!(
            client.list_tools(&cx, Some("unbound-cursor")).await,
            Err(ManagedHttpClientError::CatalogGenerationChanged)
        ));
        let mut page = catalog("lookup");
        page["nextCursor"] = json!("generation-one-page");
        let (listed, ()) = pair(client.list_tools(&cx, None), async {
            peer.discovery("access-one").await;
            peer.mcp("tools/list", "access-one", page).await;
        })
        .await;
        let CoreResult::Final(FinalCoreResult::ToolsList { result: page, .. }) = listed.unwrap()
        else {
            panic!("expected a tools catalog");
        };
        let cursor = page.payload.next_cursor.unwrap();
        assert_ne!(cursor, "generation-one-page");
        force_renewal(&session);
        let (result, ()) = pair(
            client.list_tools(&cx, Some(&cursor)),
            peer.token("refresh_token", true),
        )
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::CatalogGenerationChanged)
        ));
        assert_eq!(client.cached_credential_generation(), None);
        peer.no_more(&cx).await; // Neither discovery nor the stale cursor is sent.
        let (fresh, ()) = pair(client.list_tools(&cx, None), async {
            peer.discovery("access-two").await;
            peer.catalog("access-two", "fresh").await;
        })
        .await;
        assert_catalog(fresh.unwrap(), "fresh");
    });
}

#[test]
fn unrelated_renewal_and_reissued_wire_cursors_do_not_revive_old_handles() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        let first_page = || {
            let mut page = catalog("lookup");
            page["nextCursor"] = json!("same-wire-cursor");
            page
        };
        let (first, ()) = pair(client.list_tools(&cx, None), async {
            peer.discovery("access-one").await;
            peer.mcp("tools/list", "access-one", first_page()).await;
        })
        .await;
        let CoreResult::Final(FinalCoreResult::ToolsList { result, .. }) = first.unwrap() else {
            panic!("expected first page");
        };
        let old = result.payload.next_cursor.unwrap();
        force_renewal(&session);
        let (called, ()) = pair(client.call_tool(&cx, "lookup", json!({})), async {
            peer.token("refresh_token", true).await;
            peer.discovery("access-two").await;
            peer.mcp("tools/call", "access-two", complete()).await;
        })
        .await;
        assert!(called.is_ok());
        assert_eq!(client.cached_credential_generation(), Some(2));
        // This was the bypass: current connection == current token generation,
        // but this cursor came from the connection that renewal discarded.
        assert!(matches!(
            client.list_tools(&cx, Some(&old)).await,
            Err(ManagedHttpClientError::InvalidCatalogCursor)
        ));
        peer.no_more(&cx).await;

        let (next, ()) = pair(
            client.list_tools(&cx, None),
            peer.mcp("tools/list", "access-two", first_page()),
        )
        .await;
        let CoreResult::Final(FinalCoreResult::ToolsList { result, .. }) = next.unwrap() else {
            panic!("expected renewed first page");
        };
        let current = result.payload.next_cursor.unwrap();
        assert_ne!(old, current);
        for rejected in [old.as_str(), "same-wire-cursor"] {
            assert!(matches!(
                client.list_tools(&cx, Some(rejected)).await,
                Err(ManagedHttpClientError::InvalidCatalogCursor)
            ));
        }
        assert!(matches!(
            client.list_prompts(&cx, Some(&current)).await,
            Err(ManagedHttpClientError::InvalidCatalogCursor)
        ));
        peer.no_more(&cx).await;
        let (last, ()) = pair(client.list_tools(&cx, Some(&current)), async {
            let (mut stream, body, _) = peer.mcp_request("tools/list", "access-two").await;
            assert_eq!(body["params"]["cursor"], "same-wire-cursor");
            reply(
                &mut stream,
                200,
                json!({"jsonrpc":"2.0","id":body["id"],"result":catalog("last")}),
            )
            .await;
        })
        .await;
        assert_catalog(last.unwrap(), "last");
        assert!(matches!(
            client.list_tools(&cx, Some(&current)).await,
            Err(ManagedHttpClientError::InvalidCatalogCursor)
        ));
        peer.no_more(&cx).await;
    });
}

#[test]
fn request_cancellation_discards_connection_without_cancelling_the_shared_login() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        let cancellation = McpRequestCancellation::new();
        let (result, held_socket) = pair(
            client.call_tool_with_cancellation(&cx, &cancellation, "lookup", json!({})),
            async {
                let (stream, _, _) = peer.mcp_request("tools/call", "access-one").await;
                cancellation.cancel();
                stream // Retain the silent socket, so EOF cannot cause the failure.
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Session(
                OAuthSessionError::Cancelled
            ))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        assert!(cx.checkpoint().is_ok());
        assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
        drop(held_socket);
        peer.no_more(&cx).await;
        warmup(&cx, &peer, &mut client).await; // An explicit next call rediscovers.
    });
}

#[test]
fn unauthorized_response_never_refreshes_or_replays_the_failed_tool() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        let (result, ()) = pair(client.call_tool(&cx, "lookup", json!({})), async {
            let (mut stream, _, _) = peer.mcp_request("tools/call", "access-one").await;
            reply(
                &mut stream,
                401,
                json!({"error":"invalid_token","message":"access-one"}),
            )
            .await;
        })
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Request { .. })
        ));
        assert!(!format!("{result:?}").contains("access-one"));
        assert_eq!(client.cached_credential_generation(), None);
        assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
        peer.no_more(&cx).await;
    });
}

#[test]
fn credential_revoked_during_tls_setup_cannot_become_an_anonymous_post() {
    for revoke in [false, true] {
        run(async {
            use crate::http_executor::{
                ClientHttpConnectionError, ModernHttpClientError, ModernHttpExecutorError,
            };

            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let credential =
                crate::http_auth::BoundBearerCredential::bind(peer.resource(), "setup-token")
                    .unwrap();
            let (result, ()) = Box::pin(pair(
                peer.client_builder()
                    .http_bearer_credential(credential.clone())
                    .connect_http_with_cx(&cx),
                async {
                    let (tcp, _) = peer.listener.accept().await.unwrap();
                    if revoke {
                        credential.revoke();
                    }
                    let mut tls = peer.tls.accept(tcp).await.unwrap();
                    if revoke {
                        let mut byte = [0_u8; 1];
                        match tls.read(&mut byte).await {
                            Ok(0) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
                            other => panic!("revoked setup must write no HTTP byte: {other:?}"),
                        }
                    } else {
                        let request = read(&mut tls).await;
                        assert_eq!(request.headers["authorization"], "Bearer setup-token");
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        assert_eq!(body["method"], "server/discover");
                        reply(
                            &mut tls,
                            200,
                            json!({"jsonrpc":"2.0","id":body["id"],"result":discovery()}),
                        )
                        .await;
                    }
                },
            ))
            .await;
            if revoke {
                assert!(matches!(
                    result,
                    Err(ClientHttpConnectionError::Modern(
                        ModernHttpClientError::Executor(
                            ModernHttpExecutorError::CredentialUnavailable
                        )
                    ))
                ));
            } else {
                assert!(result.is_ok());
            }
            assert!(cx.checkpoint().is_ok());
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn owned_http_dispatch_retains_the_local_credential_terminal_reason() {
    for revoke in [false, true] {
        run(async {
            use crate::http_executor::{
                ClientHttpConnection, ModernHttpExecutorError, ModernHttpFinalCoreEvent,
                ModernHttpFinalCoreListenError,
            };
            use crate::{ExecutionTerminalReason, RequestTimeoutPolicy};
            use fastmcp_protocol::RequestId;

            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let credential = session.credential(&cx).await.unwrap().credential().clone();
            let (connected, ()) = Box::pin(pair(
                peer.client_builder()
                    .http_bearer_credential(credential.clone())
                    .connect_http_with_cx(&cx),
                peer.discovery("access-one"),
            ))
            .await;
            #[cfg(feature = "legacy-2024-11-05")]
            let ClientHttpConnection::Modern(client) = connected.unwrap() else {
                panic!("the authenticated client must select modern HTTP");
            };
            #[cfg(not(feature = "legacy-2024-11-05"))]
            let ClientHttpConnection::Modern(client) = connected.unwrap();
            let mut execution = client
                .execute_core(
                    &cx,
                    "tools/call",
                    json!({"name":"lookup","arguments":{}}),
                    RequestId::Number(41),
                    crate::sse::SseLimits::new(4096, 16384, 16).unwrap(),
                    RequestTimeoutPolicy::default(),
                )
                .unwrap();
            let control = execution.control();
            if revoke {
                credential.revoke();
                assert!(matches!(
                    execution.next_event(&cx).await,
                    Err(ModernHttpFinalCoreListenError::Executor(
                        ModernHttpExecutorError::CredentialUnavailable
                    ))
                ));
                assert_eq!(
                    control.terminal_reason(),
                    Some(ExecutionTerminalReason::CredentialUnavailable)
                );
            } else {
                let (event, ()) = pair(
                    execution.next_event(&cx),
                    peer.mcp("tools/call", "access-one", complete()),
                )
                .await;
                assert!(matches!(
                    event,
                    Ok(Some(ModernHttpFinalCoreEvent::Terminal(_)))
                ));
                assert_eq!(
                    control.terminal_reason(),
                    Some(ExecutionTerminalReason::FinalResponse)
                );
            }
            assert!(control.is_terminal_nonblocking());
            assert!(control.take_cancellation_event().is_none());
            assert!(!session.inner.closed.is_cancel_requested());
            assert!(cx.checkpoint().is_ok());
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn keeping_the_shared_session_open_in_a_reverse_handler_allows_a_continuation() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let callbacks = Arc::new(AtomicUsize::new(0));
        let called = callbacks.clone();
        let owner = session.clone();
        let handlers = ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
            called.fetch_add(1, Ordering::SeqCst);
            assert!(!owner.inner.closed.is_cancel_requested());
            Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
        });
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder().reverse_request_handlers(handlers),
            Duration::from_secs(30),
        )
        .unwrap();
        let (result, ()) = pair(client.call_tool(&cx, "lookup", json!({})), async {
            peer.discovery("access-one").await;
            peer.mcp("tools/call", "access-one", input_required()).await;
            let (mut stream, body, _) = peer.mcp_request("tools/call", "access-one").await;
            assert_eq!(body["params"]["requestState"], "bound-state");
            assert_eq!(
                body["params"]["inputResponses"],
                json!({"roots":{"roots":[]}})
            );
            reply(
                &mut stream,
                200,
                json!({"jsonrpc":"2.0","id":body["id"],"result":complete()}),
            )
            .await;
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);
        assert_eq!(client.cached_credential_generation(), Some(1));
        assert!(!session.inner.closed.is_cancel_requested());
        let mut sibling =
            ManagedHttpClient::new(session, peer.client_builder(), Duration::from_secs(30))
                .unwrap();
        let (result, ()) = pair(sibling.call_tool(&cx, "lookup", json!({})), async {
            peer.discovery("access-one").await;
            peer.mcp("tools/call", "access-one", complete()).await;
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(sibling.cached_credential_generation(), Some(1));
        peer.no_more(&cx).await;
    });
}

#[test]
fn closing_the_shared_session_in_a_reverse_handler_prevents_a_continuation() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let callbacks = Arc::new(AtomicUsize::new(0));
        let called = callbacks.clone();
        let owner = session.clone();
        let handlers = ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
            called.fetch_add(1, Ordering::SeqCst);
            owner.close();
            Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
        });
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder().reverse_request_handlers(handlers),
            Duration::from_secs(30),
        )
        .unwrap();
        let (result, ()) = pair(client.call_tool(&cx, "lookup", json!({})), async {
            peer.discovery("access-one").await;
            peer.mcp("tools/call", "access-one", input_required()).await;
        })
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Session(OAuthSessionError::Closed))
        ));
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);
        assert_eq!(client.cached_credential_generation(), None);
        peer.no_more(&cx).await;
    });
}

#[test]
fn quiet_response_is_bounded_by_the_whole_operation_deadline() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client =
            ManagedHttpClient::new(session, peer.client_builder(), Duration::from_secs(30))
                .unwrap();
        warmup(&cx, &peer, &mut client).await;
        client.operation_timeout = Duration::from_secs(2);
        let (result, held_socket) = pair(client.call_tool(&cx, "lookup", json!({})), async {
            let (mut stream, _, _) = peer.mcp_request("tools/call", "access-one").await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{").await.unwrap();
            stream
        }).await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Session(OAuthSessionError::TimedOut))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        drop(held_socket);
        peer.no_more(&cx).await;
    });
}

#[test]
fn independent_high_level_clients_share_one_refresh_exchange() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut first = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        let mut second = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        force_renewal(&session);
        let ((a, b), (refreshes, discoveries, calls)) = Box::pin(pair(
            pair(
                first.call_tool(&cx, "lookup", json!({"caller":1})),
                second.call_tool(&cx, "lookup", json!({"caller":2})),
            ),
            async {
                let mut refreshes = 0;
                let mut discoveries = 0;
                let mut calls = 0;
                for _ in 0..5 {
                    let (mut stream, request) = peer.next().await;
                    if request.target == "/token" {
                        assert!(!request.headers.contains_key("authorization"));
                        let fields = form(std::str::from_utf8(&request.body).unwrap());
                        assert_eq!(fields["grant_type"], "refresh_token");
                        assert_eq!(fields["refresh_token"], "refresh-one");
                        refreshes += 1;
                        reply(&mut stream, 200, token_result(true)).await;
                    } else {
                        assert_eq!(request.target, "/mcp");
                        assert_eq!(request.headers["authorization"], "Bearer access-two");
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        let result = match body["method"].as_str().unwrap() {
                            "server/discover" => {
                                discoveries += 1;
                                discovery()
                            }
                            "tools/call" => {
                                calls += 1;
                                complete()
                            }
                            _ => panic!("unexpected operation"),
                        };
                        reply(
                            &mut stream,
                            200,
                            json!({"jsonrpc":"2.0","id":body["id"],"result":result}),
                        )
                        .await;
                    }
                }
                (refreshes, discoveries, calls)
            },
        ))
        .await;
        assert!(a.is_ok() && b.is_ok());
        assert_eq!((refreshes, discoveries, calls), (1, 2, 2));
        assert_eq!(first.cached_credential_generation(), Some(2));
        assert_eq!(second.cached_credential_generation(), Some(2));
        peer.no_more(&cx).await;
    });
}

#[test]
fn reviewed_header_repair_and_mrtr_stay_on_the_original_grant() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let owner = session.clone();
        let callbacks = Arc::new(AtomicUsize::new(0));
        let count = callbacks.clone();
        let handlers = ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
            count.fetch_add(1, Ordering::SeqCst);
            force_renewal(&owner); // Becoming due must not rotate an active exchange.
            Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
        });
        let schema = |field: &str| {
            json!({"type":"object","properties":{
            "region":{"type":"string","x-mcp-header":field}}})
        };
        let reviewed =
            ReviewedToolHeaders::new(peer.resource(), "lookup", schema("Old"), |_| true).unwrap();
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder().reverse_request_handlers(handlers),
            Duration::from_secs(30),
        )
        .unwrap();
        let (result, ()) = pair(
            client.call_tool_with_reviewed_headers(
                &cx,
                json!({"region":"east"}),
                &reviewed,
                &|_| true,
            ),
            async {
                peer.discovery("access-one").await;
                let (mut stream, body, headers) =
                    peer.mcp_request("tools/call", "access-one").await;
                assert_eq!(headers["mcp-param-old"], "east");
                reply(
                    &mut stream,
                    400,
                    json!({"jsonrpc":"2.0","id":body["id"],"error":{
                "code":fastmcp_protocol::HEADER_MISMATCH_ERROR_CODE,
                "message":fastmcp_protocol::HEADER_MISMATCH_MESSAGE}}),
                )
                .await;
                peer.mcp(
                    "tools/list",
                    "access-one",
                    json!({"resultType":"complete","ttlMs":0,"cacheScope":"private",
                "tools":[{"name":"lookup","inputSchema":schema("Region")}]}),
                )
                .await;
                for result in [input_required(), complete()] {
                    let (mut stream, body, headers) =
                        peer.mcp_request("tools/call", "access-one").await;
                    assert_eq!(headers["mcp-param-region"], "east");
                    assert!(!headers.contains_key("mcp-param-old"));
                    reply(
                        &mut stream,
                        200,
                        json!({"jsonrpc":"2.0","id":body["id"],"result":result}),
                    )
                    .await;
                }
            },
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);
        assert_eq!(client.cached_credential_generation(), Some(1));
        let (next, ()) = pair(client.list_tools(&cx, None), async {
            peer.token("refresh_token", true).await;
            peer.discovery("access-two").await;
            peer.catalog("access-two", "renewed").await;
        })
        .await;
        assert_catalog(next.unwrap(), "renewed");
        assert_eq!(client.cached_credential_generation(), Some(2));
    });
}

#[test]
fn pre_cancelled_call_retires_catalog_custody_before_any_network_poll() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        let mut page = catalog("lookup");
        page["nextCursor"] = json!("retired-wire-cursor");
        let (listed, ()) = pair(client.list_tools(&cx, None), async {
            peer.discovery("access-one").await;
            peer.mcp("tools/list", "access-one", page).await;
        })
        .await;
        let CoreResult::Final(FinalCoreResult::ToolsList { result, .. }) = listed.unwrap() else {
            panic!("expected a catalog page with live continuation custody");
        };
        let cursor = result.payload.next_cursor.unwrap();
        assert_eq!(client.cached_credential_generation(), Some(1));

        let cancellation = McpRequestCancellation::new();
        cancellation.cancel();
        let mut call =
            Box::pin(client.call_tool_with_cancellation(&cx, &cancellation, "lookup", json!({})));
        poll_fn(|task| {
            assert!(matches!(
                call.as_mut().poll(task),
                Poll::Ready(Err(ManagedHttpClientError::Session(
                    OAuthSessionError::Cancelled
                )))
            ));
            Poll::Ready(())
        })
        .await;
        drop(call);
        assert_eq!(client.cached_credential_generation(), None);
        assert!(matches!(
            client.list_tools(&cx, Some(&cursor)).await,
            Err(ManagedHttpClientError::CatalogGenerationChanged)
        ));
        peer.no_more(&cx).await;

        // Local cancellation retires only the client's retained connection,
        // not the login or parent. A fresh explicit call must rediscover and
        // succeeds with the original credential, without a token refresh.
        let snapshot = session.credential(&cx).await.unwrap();
        assert_eq!(snapshot.generation(), 1);
        assert!(!snapshot.credential().is_revoked());
        assert!(cx.checkpoint().is_ok());
        warmup(&cx, &peer, &mut client).await;
        assert_eq!(client.cached_credential_generation(), Some(1));
        assert!(matches!(
            client.list_tools(&cx, Some(&cursor)).await,
            Err(ManagedHttpClientError::InvalidCatalogCursor)
        ));
        peer.no_more(&cx).await;
    });
}

#[test]
fn shared_login_close_retires_cached_connection_on_the_first_refused_poll() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        assert_eq!(client.cached_credential_generation(), Some(1));
        session.close();
        let mut call = Box::pin(client.list_tools(&cx, None));
        poll_fn(|task| {
            assert!(matches!(
                call.as_mut().poll(task),
                Poll::Ready(Err(ManagedHttpClientError::Session(
                    OAuthSessionError::Closed
                )))
            ));
            Poll::Ready(())
        })
        .await;
        drop(call);
        assert_eq!(client.cached_credential_generation(), None);
        assert!(matches!(
            client.call_tool(&cx, "lookup", json!({})).await,
            Err(ManagedHttpClientError::Session(OAuthSessionError::Closed))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        assert!(cx.checkpoint().is_ok());
        peer.no_more(&cx).await;
    });
}

#[test]
fn local_client_close_does_not_revoke_a_sibling_or_the_shared_login() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut closed = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        let mut sibling = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        closed.close();
        closed.close();
        assert!(matches!(
            closed.list_tools(&cx, None).await,
            Err(ManagedHttpClientError::Closed)
        ));
        assert!(
            !session
                .credential(&cx)
                .await
                .unwrap()
                .credential()
                .is_revoked()
        );
        warmup(&cx, &peer, &mut sibling).await;
        let snapshot = session.credential(&cx).await.unwrap();
        snapshot.credential().revoke();
        assert!(matches!(
            sibling.call_tool(&cx, "lookup", json!({})).await,
            Err(ManagedHttpClientError::Session(
                OAuthSessionError::LoginRequired
            ))
        ));
        assert_eq!(sibling.cached_credential_generation(), None);
        peer.no_more(&cx).await;
    });
}

#[test]
fn abandoned_polled_call_cannot_restore_its_half_consumed_connection() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        let reached = std::sync::atomic::AtomicBool::new(false);
        let mut call = Box::pin(client.call_tool(&cx, "lookup", json!({})));
        let ((), held_socket) = pair(
            poll_fn(|task| {
                assert!(call.as_mut().poll(task).is_pending());
                if reached.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
            async {
                let (stream, _, _) = peer.mcp_request("tools/call", "access-one").await;
                reached.store(true, Ordering::SeqCst);
                poll_fn(|task| {
                    task.waker().wake_by_ref();
                    Poll::Ready(())
                })
                .await;
                stream
            },
        )
        .await;
        drop(call);
        assert_eq!(client.cached_credential_generation(), None);
        assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
        drop(held_socket);
        peer.no_more(&cx).await;
        warmup(&cx, &peer, &mut client).await;
    });
}

#[test]
fn failed_renewal_cannot_fall_back_to_the_old_connection_or_anonymous_traffic() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            peer.client_builder(),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        force_renewal(&session);
        let (result, ()) = pair(client.call_tool(&cx, "lookup", json!({})), async {
            let (mut stream, request) = peer.next().await;
            assert_eq!(request.target, "/token");
            let fields = form(std::str::from_utf8(&request.body).unwrap());
            assert_eq!(fields["refresh_token"], "refresh-one");
            reply(&mut stream, 400, json!({"error":"invalid_grant"})).await;
        })
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Session(OAuthSessionError::OAuth(
                OAuthError::TokenEndpointRejected
            )))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        assert!(matches!(
            client.list_tools(&cx, None).await,
            Err(ManagedHttpClientError::Session(
                OAuthSessionError::LoginRequired
            ))
        ));
        peer.no_more(&cx).await;
    });
}

#[test]
fn resource_template_and_prompt_calls_use_the_same_authenticated_client() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client =
            ManagedHttpClient::new(session, peer.client_builder(), Duration::from_secs(30))
                .unwrap();
        pair(async {
            assert!(matches!(client.list_resources(&cx, None).await.unwrap(),
                CoreResult::Final(FinalCoreResult::ResourcesList { .. })));
            assert!(matches!(client.list_resource_templates(&cx, None).await.unwrap(),
                CoreResult::Final(FinalCoreResult::ResourceTemplatesList { .. })));
            assert!(matches!(client.read_resource(&cx, "note://one").await.unwrap(),
                CoreResult::Final(FinalCoreResult::ResourcesRead { .. })));
            assert!(matches!(client.list_prompts(&cx, None).await.unwrap(),
                CoreResult::Final(FinalCoreResult::PromptsList { .. })));
            assert!(matches!(client.get_prompt(&cx, "greet", HashMap::new()).await.unwrap(),
                CoreResult::Final(FinalCoreResult::PromptsGet { .. })));
        }, async {
            peer.discovery("access-one").await;
            for (method, result) in [
                ("resources/list", json!({"resultType":"complete","resources":[{"uri":"note://one","name":"note"}],"ttlMs":0,"cacheScope":"private"})),
                ("resources/templates/list", json!({"resultType":"complete","resourceTemplates":[{"uriTemplate":"note://{name}","name":"notes"}],"ttlMs":0,"cacheScope":"private"})),
                ("resources/read", json!({"resultType":"complete","contents":[{"uri":"note://one","text":"hello"}],"ttlMs":0,"cacheScope":"private"})),
                ("prompts/list", json!({"resultType":"complete","prompts":[{"name":"greet"}],"ttlMs":0,"cacheScope":"private"})),
                ("prompts/get", json!({"resultType":"complete","messages":[{"role":"user","content":{"type":"text","text":"hello"}}]})),
            ] {
                peer.mcp(method, "access-one", result).await;
            }
        }).await;
        assert_eq!(client.cached_credential_generation(), Some(1));
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_extension_frame_budget_matches_json_and_multiline_sse() {
    const FRAME_BYTES: usize = 512;
    const SOURCE: &str = r#"{"resultType":"com.example/raw-result","value":7.30e-2}"#;
    for use_sse in [false, true] {
        for maximum in [FRAME_BYTES, FRAME_BYTES - 1] {
            run(async {
                let cx = Cx::current().unwrap();
                let peer = Peer::new().await;
                let session = peer.login(&cx).await;
                let (id, builder, _) = managed_extension_builder(&peer);
                let mut client =
                    ManagedHttpClient::new(session, builder, Duration::from_secs(30)).unwrap();
                let observed = AtomicUsize::new(0);
                let mut observer = |_: &ModernHttpExtensionEvent| {
                    observed.fetch_add(1, Ordering::SeqCst);
                };
                let (result, ()) = Box::pin(pair(
                    client.request_final_extension_with_events(
                        &cx,
                        &id,
                        "example/echo",
                        json!({}),
                        ManagedExtensionLimits::new(maximum, 4096, 1).unwrap(),
                        &mut observer,
                    ),
                    async {
                        peer.mcp(
                            "server/discover",
                            "access-one",
                            extension_discovery(json!({"mode":"raw"})),
                        )
                        .await;
                        let (mut stream, request, _) =
                            peer.mcp_request("example/echo", "access-one").await;
                        let mut payload = format!(
                            r#"{{"jsonrpc":"2.0","id":{},"result":{SOURCE}}}"#,
                            request["id"]
                        );
                        // Insert legal JSON whitespace inside the envelope.
                        // The extra data prefixes alone cost over 64 bytes.
                        payload.insert_str(1, &"\n".repeat(FRAME_BYTES - payload.len()));
                        if use_sse {
                            let lines = payload.replace('\n', "\r\ndata: ");
                            let body = format!("\u{feff}data: {lines}\r\n\r\n");
                            extension_reply(&mut stream, "text/event-stream", &body).await;
                        } else {
                            extension_reply(&mut stream, "application/json", &payload).await;
                        }
                    },
                ))
                .await;
                if maximum == FRAME_BYTES {
                    assert_eq!(result.unwrap().raw_result_source(), SOURCE);
                    assert_eq!(client.cached_credential_generation(), Some(1));
                } else {
                    assert!(matches!(
                        result,
                        Err(ManagedHttpClientError::Request { code: None })
                    ));
                    assert_eq!(client.cached_credential_generation(), None);
                }
                assert_eq!(observed.load(Ordering::SeqCst), 0);
                peer.no_more(&cx).await;
            });
        }
    }
}

#[test]
fn managed_extensions_authenticated_json_sse_preserve_source_and_live_progress() {
    for use_sse in [false, true] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let (id, builder, _) = managed_extension_builder(&peer);
            let mut client =
                ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30)).unwrap();
            let source =
                r#"{"resultType":"com.example/raw-result","value":7.30e-2,"extra":{"n":1.20e+4}}"#;
            let observed = Arc::new(AtomicUsize::new(0));
            let mut observer = |event: &ModernHttpExtensionEvent| {
                let ModernHttpExtensionEvent::Progress(progress) = event else {
                    panic!("only nonterminal progress is expected by this observer");
                };
                assert_eq!(progress.progress.as_str(), "7.30e-2");
                assert_eq!(progress.total.as_ref().unwrap().as_str(), "1.20e+4");
                assert_eq!(
                    serde_json::to_value(&progress.progress_token).unwrap(),
                    json!("managed-extension")
                );
                observed.fetch_add(1, Ordering::SeqCst);
            };
            let (result, request_id) = Box::pin(pair(
                client.request_final_extension_with_events(
                    &cx,
                    &id,
                    "example/echo",
                    json!({
                        "input":"ok",
                        "_meta":{
                            "progressToken":"managed-extension",
                            "io.modelcontextprotocol/clientCapabilities":{
                                "extensions":{"com.example/raw":{"mode":"forged"}}
                            }
                        }
                    }),
                    ManagedExtensionLimits::new(4096, 16384, 4).unwrap(),
                    &mut observer,
                ),
                async {
                    peer.mcp(
                        "server/discover",
                        "access-one",
                        extension_discovery(json!({"mode":"raw"})),
                    )
                    .await;
                    let (mut stream, request, _) =
                        peer.mcp_request("example/echo", "access-one").await;
                    assert_eq!(request["params"]["input"], "ok");
                    assert_eq!(
                        request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]
                            ["extensions"]["com.example/raw"],
                        json!({"mode":"raw"})
                    );
                    let response = format!(
                        r#"{{"jsonrpc":"2.0","id":{},"result":{source}}}"#,
                        request["id"]
                    );
                    if use_sse {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
                        extension_sse_chunk(
                            &mut stream,
                            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"managed-extension","progress":7.30e-2,"total":1.20e+4}}"#,
                        )
                        .await;
                        // The peer deliberately withholds the terminal until
                        // the caller has observed progress from the live body.
                        asupersync::time::timeout_at(
                            cx.now().saturating_add_nanos(5_000_000_000),
                            async {
                                while observed.load(Ordering::SeqCst) == 0 {
                                    asupersync::runtime::yield_now().await;
                                }
                            },
                        )
                        .await
                        .expect("progress must arrive before the terminal is sent");
                        let event = format!("data: {response}\n\n");
                        stream
                            .write_all(
                                format!("{:x}\r\n{event}\r\n0\r\n\r\n", event.len()).as_bytes(),
                            )
                            .await
                            .unwrap();
                        stream.shutdown().await.unwrap();
                    } else {
                        extension_reply(&mut stream, "application/json", &response).await;
                    }
                    request["id"].clone()
                },
            ))
            .await;
            let result = result.unwrap();
            assert_eq!(
                serde_json::to_value(result.request_id()).unwrap(),
                request_id
            );
            assert_eq!(result.raw_result_source(), source);
            assert_eq!(
                result.result(),
                &serde_json::from_str::<Value>(source).unwrap()
            );
            assert_eq!(observed.load(Ordering::SeqCst), usize::from(use_sse));
            assert_eq!(client.cached_credential_generation(), Some(1));
            assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_extensions_reject_one_sided_discovery_and_foreign_result_owners() {
    for (advertised, use_sse) in [(false, false), (true, false), (true, true)] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let (id, builder, _) = managed_extension_builder(&peer);
            let mut client =
                ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30)).unwrap();
            let (result, ()) = Box::pin(pair(
                client.request_final_extension(&cx, &id, "example/echo", json!({})),
                async {
                    peer.mcp(
                        "server/discover",
                        "access-one",
                        if advertised {
                            extension_discovery(json!({"mode":"raw"}))
                        } else {
                            discovery()
                        },
                    )
                    .await;
                    if advertised {
                        let (mut stream, request, _) =
                            peer.mcp_request("example/echo", "access-one").await;
                        // Both owners were negotiated; the other owner's
                        // discriminator still cannot satisfy this request.
                        let response = format!(
                            r#"{{"jsonrpc":"2.0","id":{},"result":{{"resultType":"com.example/other-result","private":"private-extension-payload"}}}}"#,
                            request["id"]
                        );
                        if use_sse {
                            extension_reply(
                                &mut stream,
                                "text/event-stream",
                                &format!("data: {response}\n\n"),
                            )
                            .await;
                        } else {
                            extension_reply(&mut stream, "application/json", &response).await;
                        }
                    }
                },
            ))
            .await;
            let error = result.unwrap_err();
            if advertised {
                assert!(matches!(
                    error,
                    ManagedHttpClientError::Request {
                        code: Some(McpErrorCode::InvalidRequest)
                    }
                ));
            }
            let diagnostic = format!("{error:?} {error}");
            for private in [
                "access-one",
                "private-extension-payload",
                "com.example/other-result",
            ] {
                assert!(!diagnostic.contains(private));
            }
            assert_eq!(client.cached_credential_generation(), None);
            assert!(!session.inner.closed.is_cancel_requested());
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_extensions_pending_cancel_or_revocation_retires_only_owned_state() {
    for revoke in [false, true] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let credential = session.credential(&cx).await.unwrap().credential().clone();
            let cancellation = McpRequestCancellation::new();
            let (id, builder, _) = managed_extension_builder(&peer);
            let mut client =
                ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30)).unwrap();
            let (result, mut held_socket) = Box::pin(pair(
                client.request_final_extension_with_cancellation(
                    &cx,
                    &cancellation,
                    &id,
                    "example/echo",
                    json!({}),
                ),
                async {
                    peer.mcp(
                        "server/discover",
                        "access-one",
                        extension_discovery(json!({"mode":"raw"})),
                    )
                    .await;
                    let (mut stream, _, _) =
                        peer.mcp_request("example/echo", "access-one").await;
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{").await.unwrap();
                    if revoke {
                        credential.revoke();
                    } else {
                        cancellation.cancel();
                    }
                    stream // Keep the unfinished body alive until cancellation wins.
                },
            ))
            .await;
            if revoke {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(
                        OAuthSessionError::LoginRequired
                    ))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(
                        OAuthSessionError::Cancelled
                    ))
                ));
            }
            assert_eq!(client.cached_credential_generation(), None);
            assert_eq!(credential.is_revoked(), revoke);
            assert!(!session.inner.closed.is_cancel_requested());
            assert!(cx.checkpoint().is_ok());
            let mut byte = [0_u8; 1];
            let closed = asupersync::time::timeout_at(
                cx.now().saturating_add_nanos(5_000_000_000),
                held_socket.read(&mut byte),
            )
            .await
            .expect("retirement must close the pending request's TLS connection");
            assert!(matches!(closed, Ok(0) | Err(_)));
            drop(held_socket);
            peer.no_more(&cx).await;

            if revoke {
                assert!(matches!(
                    session.credential(&cx).await,
                    Err(OAuthSessionError::LoginRequired)
                ));
                peer.no_more(&cx).await;
            } else {
                let (_, builder, _) = managed_extension_builder(&peer);
                let mut sibling =
                    ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30))
                        .unwrap();
                // Both a fresh explicit call on the cancelled owner and an
                // independent client retain the original, unrevoked login.
                for target in [&mut client, &mut sibling] {
                    let (result, ()) = Box::pin(pair(
                        target.request_final_extension(&cx, &id, "example/echo", json!({})),
                        async {
                            peer.mcp(
                                "server/discover",
                                "access-one",
                                extension_discovery(json!({"mode":"raw"})),
                            )
                            .await;
                            peer.mcp(
                                "example/echo",
                                "access-one",
                                json!({"resultType":"com.example/raw-result","value":23}),
                            )
                            .await;
                        },
                    ))
                    .await;
                    assert_eq!(result.unwrap().result()["value"], 23);
                    assert_eq!(target.cached_credential_generation(), Some(1));
                }
                peer.no_more(&cx).await;
            }
        });
    }
}

#[test]
fn managed_extensions_callback_authority_loss_discards_buffered_events_and_terminal() {
    #[derive(Clone, Copy)]
    enum Stop {
        Cancel,
        Revoke,
        Logout,
    }
    for stop in [Stop::Cancel, Stop::Revoke, Stop::Logout] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let credential = session.credential(&cx).await.unwrap().credential().clone();
            let cancellation = McpRequestCancellation::new();
            let (id, builder, _) = managed_extension_builder(&peer);
            let mut client =
                ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30)).unwrap();
            let observed = Arc::new(AtomicUsize::new(0));
            let mut observer = |event: &ModernHttpExtensionEvent| {
                assert!(matches!(event, ModernHttpExtensionEvent::Progress(_)));
                observed.fetch_add(1, Ordering::SeqCst);
                match stop {
                    Stop::Cancel => {
                        cancellation.cancel();
                    }
                    Stop::Revoke => {
                        credential.revoke();
                    }
                    Stop::Logout => {
                        session.close();
                    }
                }
            };
            let (result, ()) = Box::pin(pair(
                client.request_final_extension_with_events_and_cancellation(
                    &cx,
                    &cancellation,
                    &id,
                    "example/echo",
                    json!({"_meta":{"progressToken":"managed-extension"}}),
                    ManagedExtensionLimits::new(4096, 16384, 4).unwrap(),
                    &mut observer,
                ),
                async {
                    peer.mcp(
                        "server/discover",
                        "access-one",
                        extension_discovery(json!({"mode":"raw"})),
                    )
                    .await;
                    let (mut stream, request, _) =
                        peer.mcp_request("example/echo", "access-one").await;
                    let first = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"managed-extension","progress":1}}"#;
                    let second = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"managed-extension","progress":2}}"#;
                    let terminal = format!(
                        r#"{{"jsonrpc":"2.0","id":{},"result":{{"resultType":"com.example/raw-result","private":"withheld-terminal"}}}}"#,
                        request["id"]
                    );
                    // All three frames can be ready in one native read. Host
                    // effects during the first callback must still stop the
                    // second callback and prevent a successful return value.
                    extension_reply(
                        &mut stream,
                        "text/event-stream",
                        &format!("data: {first}\n\ndata: {second}\n\ndata: {terminal}\n\n"),
                    )
                    .await;
                },
            ))
            .await;
            match stop {
                Stop::Cancel => assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(
                        OAuthSessionError::Cancelled
                    ))
                )),
                Stop::Revoke => assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(
                        OAuthSessionError::LoginRequired
                    ))
                )),
                Stop::Logout => assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(OAuthSessionError::Closed))
                )),
            }
            assert_eq!(observed.load(Ordering::SeqCst), 1);
            assert_eq!(client.cached_credential_generation(), None);
            assert!(cx.checkpoint().is_ok());
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn managed_extensions_preflight_and_event_budget_refuse_before_observation() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let (id, builder, _) = managed_extension_builder(&peer);
        let mut client =
            ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30)).unwrap();
        for parameters in [Value::Null, json!({"_meta":null})] {
            assert!(matches!(
                client
                    .request_final_extension(&cx, &id, "example/echo", parameters)
                    .await,
                Err(ManagedHttpClientError::InvalidPolicy)
            ));
        }
        let cancellation = McpRequestCancellation::new();
        cancellation.cancel();
        assert!(matches!(
            client
                .request_final_extension_with_cancellation(
                    &cx,
                    &cancellation,
                    &id,
                    "example/echo",
                    json!({}),
                )
                .await,
            Err(ManagedHttpClientError::Session(
                OAuthSessionError::Cancelled
            ))
        ));
        peer.no_more(&cx).await;

        let observed = AtomicUsize::new(0);
        let mut observer = |_: &ModernHttpExtensionEvent| {
            observed.fetch_add(1, Ordering::SeqCst);
        };
        let (result, ()) = Box::pin(pair(
            client.request_final_extension_with_events(
                &cx,
                &id,
                "example/echo",
                json!({"_meta":{"progressToken":"managed-extension"}}),
                ManagedExtensionLimits::new(4096, 8192, 0).unwrap(),
                &mut observer,
            ),
            async {
                peer.mcp(
                    "server/discover",
                    "access-one",
                    extension_discovery(json!({"mode":"raw"})),
                )
                .await;
                let (mut stream, request, _) =
                    peer.mcp_request("example/echo", "access-one").await;
                let progress = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"managed-extension","progress":1}}"#;
                let terminal = format!(
                    r#"{{"jsonrpc":"2.0","id":{},"result":{{"resultType":"com.example/raw-result","value":7}}}}"#,
                    request["id"]
                );
                extension_reply(
                    &mut stream,
                    "text/event-stream",
                    &format!("data: {progress}\n\ndata: {terminal}\n\n"),
                )
                .await;
            },
        ))
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Request {
                code: Some(McpErrorCode::InvalidRequest)
            })
        ));
        assert_eq!(observed.load(Ordering::SeqCst), 0);
        assert_eq!(client.cached_credential_generation(), None);
        assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
        assert!(cx.checkpoint().is_ok());
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_extensions_renewal_rechecks_changed_settings_without_replay() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let (id, builder, _) = managed_extension_builder(&peer);
        let mut client =
            ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30)).unwrap();
        let (first, ()) = Box::pin(pair(
            client.request_final_extension(&cx, &id, "example/echo", json!({"turn":1})),
            async {
                peer.mcp(
                    "server/discover",
                    "access-one",
                    extension_discovery(json!({"mode":"raw"})),
                )
                .await;
                peer.mcp(
                    "example/echo",
                    "access-one",
                    json!({"resultType":"com.example/raw-result","turn":1}),
                )
                .await;
            },
        ))
        .await;
        assert_eq!(first.unwrap().result()["turn"], 1);
        assert_eq!(client.cached_credential_generation(), Some(1));

        force_renewal(&session);
        let (refused, ()) = Box::pin(pair(
            client.request_final_extension(&cx, &id, "example/echo", json!({"turn":2})),
            async {
                peer.token("refresh_token", true).await;
                peer.mcp(
                    "server/discover",
                    "access-two",
                    extension_discovery(json!({"mode":"changed-after-renewal"})),
                )
                .await;
            },
        ))
        .await;
        assert!(matches!(refused, Err(ManagedHttpClientError::Connection)));
        assert_eq!(client.cached_credential_generation(), None);
        assert_eq!(session.credential(&cx).await.unwrap().generation(), 2);
        peer.no_more(&cx).await;

        // An explicit later operation may discover compatible settings under
        // the new grant. The failed operation is never replayed or returned.
        let (fresh, ()) = Box::pin(pair(
            client.request_final_extension(&cx, &id, "example/echo", json!({"turn":3})),
            async {
                peer.mcp(
                    "server/discover",
                    "access-two",
                    extension_discovery(json!({"mode":"raw"})),
                )
                .await;
                let (mut stream, request, _) = peer.mcp_request("example/echo", "access-two").await;
                assert_eq!(request["params"]["turn"], 3);
                reply(
                    &mut stream,
                    200,
                    json!({
                        "jsonrpc":"2.0","id":request["id"],
                        "result":{"resultType":"com.example/raw-result","turn":3}
                    }),
                )
                .await;
            },
        ))
        .await;
        assert_eq!(fresh.unwrap().result()["turn"], 3);
        assert_eq!(client.cached_credential_generation(), Some(2));
        peer.no_more(&cx).await;
    });
}

#[test]
fn managed_extensions_notifications_use_fresh_proof_and_do_not_allocate_request_ids() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let (id, builder, resolutions) = managed_extension_builder(&peer);
        let mut client =
            ManagedHttpClient::new(session.clone(), builder, Duration::from_secs(30)).unwrap();
        for value in [1, 2] {
            let before = resolutions.load(Ordering::SeqCst);
            let (sent, ()) = Box::pin(pair(
                client.notify_final_extension(
                    &cx,
                    &id,
                    "example/events",
                    json!({"value":value}),
                ),
                async {
                    if value == 1 {
                        peer.mcp(
                            "server/discover",
                            "access-one",
                            extension_discovery(json!({"mode":"raw"})),
                        )
                        .await;
                    }
                    let (mut stream, request) = peer.next().await;
                    assert_eq!(request.target, "/mcp");
                    assert_eq!(request.headers["authorization"], "Bearer access-one");
                    for name in [
                        "mcp-protocol-version",
                        "mcp-method",
                        "mcp-name",
                        "mcp-session-id",
                    ] {
                        assert!(!request.headers.contains_key(name));
                    }
                    let body: Value = serde_json::from_slice(&request.body).unwrap();
                    assert_eq!(
                        body,
                        json!({
                            "jsonrpc":"2.0",
                            "method":"example/events",
                            "params":{
                                "value":value,
                                "_meta":{"com.example/proof":{"mode":"raw"}}
                            }
                        })
                    );
                    stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                    stream.shutdown().await.unwrap();
                },
            ))
            .await;
            sent.unwrap();
            let after = resolutions.load(Ordering::SeqCst);
            if value == 1 {
                assert!(after > before);
            } else {
                assert_eq!(
                    after,
                    before + 1,
                    "every message needs fresh compatibility proof"
                );
            }
        }
        let (result, ()) = Box::pin(pair(
            client.request_final_extension(&cx, &id, "example/echo", json!({})),
            async {
                let (mut stream, request, _) = peer.mcp_request("example/echo", "access-one").await;
                assert_eq!(
                    request["id"], 2,
                    "only discovery consumed an earlier request ID"
                );
                reply(
                    &mut stream,
                    200,
                    json!({
                        "jsonrpc":"2.0","id":request["id"],
                        "result":{"resultType":"com.example/raw-result","value":9}
                    }),
                )
                .await;
            },
        ))
        .await;
        assert_eq!(result.unwrap().result()["value"], 9);

        let before = resolutions.load(Ordering::SeqCst);
        assert!(
            client
                .notify_final_extension(
                    &cx,
                    &id,
                    "example/events",
                    json!({"value":3,"_meta":{"com.example/proof":{"mode":"forged"}}}),
                )
                .await
                .is_err()
        );
        assert_eq!(resolutions.load(Ordering::SeqCst), before);
        assert_eq!(client.cached_credential_generation(), None);
        assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
        peer.no_more(&cx).await;
    });
}

mod core_recovery;
mod mrtr;

#[cfg(feature = "apps")]
mod apps;
