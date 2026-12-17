//! Public native HTTPS listener exercised over real, certificate-verified TLS.
//!
//! HTTPS cases use no proxy, injected HTTP response, disabled verifier,
//! environment mutation or permanent trust-store change. The inlined identity
//! is TEST ONLY and survives RCH's *.pem exclusion. HTTPS application calls
//! reach Server::bind_secured_https. The WebSocket module uses a transparent
//! TLS front to exercise the native Upgrade authentication and MCP dispatcher.

#![forbid(unsafe_code)]
// bd-pf5n7: applied here although this target did NOT emit in the default-feature
// census — it emitted under run:legneg-verify, which ran with features. Its absence
// from the cold census is an artefact of the feature set, not a property of the
// target, so excluding it would leave a known emitter untouched by construction.
// Cause as in the six: the default 128 is exceeded resolving async blocks through
// `handle_secured_async` -> `await_dispatch` in fastmcp-server PRODUCTION source
// (endpoint.rs:164, :297).
// THIS TARGET IS THE WEAKEST CASE OF THE SEVEN AND IS LABELLED AS SUCH. It did NOT
// emit in the a8574340 cold check, because that check covered the DEFAULT feature
// set; it emitted under run:legneg-verify, which ran WITH features. So the "256 is
// sufficient" evidence that supports the other six DOES NOT COVER THIS FILE — its
// emitting configuration has never been re-checked after the raise. The attribute
// is applied here because excluding a known emitter on the strength of a run that
// could not observe it would be excluding it by construction, not by evidence.
// The direct call-graph reading (`await_dispatch` has no self-call and no direct
// call back into `handle_secured_async`) applies here as it does there, with the
// same blind spot: DIRECT CALLS ONLY, and this module holds two type-erasure points
// (scope_policy.rs:251, endpoint/listener.rs:285), so it does not establish that the
// call graph is acyclic.
// COST: raising removes the early warning that depth is growing; it does NOT change
// codegen, so no runtime exposure is created or removed. The production-side repair
// is filed apart.
#![recursion_limit = "256"]

#[cfg(feature = "proxy")]
#[path = "https_native_listener/proxy_http_security.rs"]
mod proxy_http_security;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::TcpStream;
use asupersync::runtime::TaskHandle;
use asupersync::tls::{Certificate, CertificateChain, PrivateKey, TlsAcceptor, TlsConnector};
use asupersync::types::CancelKind;
use fastmcp_core::{AuthContext, McpContext, McpResult, OperatorLifecycle, OperatorSnapshot};
use fastmcp_protocol::{Content, FINAL_PROTOCOL_VERSION, Tool, protocol_policy::ProtocolPolicy};
use fastmcp_server::http_admission::security::endpoint::listener::SecuredHttpIoLimits;
use fastmcp_server::http_admission::security::{
    HttpSecurityPolicy, resource_metadata::ProtectedResourceMetadata,
};
use fastmcp_server::http_admission::{HttpAdmissionLimits, HttpEndpointConfig};
use fastmcp_server::oauth::{
    AuthorizationApprovalBackend, AuthorizationApprovalDecision, AuthorizationApprovalDisposition,
    AuthorizationApprovalGeneration, AuthorizationApprovalRequest, OAuthHttpRoutes, OAuthServer,
    OAuthServerConfig,
};
use fastmcp_server::{
    AuthProvider, AuthRequest, HttpMetricsConfig, HttpOperatorHandle, HttpServerConfig,
    HttpServerShutdown, Server, StaticTokenVerifier, TokenAuthProvider, ToolHandler,
};
use fastmcp_transport::http::{HttpMethod, HttpRequest, HttpResponse, HttpStatus};
use serde_json::{Value, json};

const ROOT: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";
const LEAF: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBjjCCATSgAwIBAgICA+owCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABPPKylLna9VpWAlpshHBhSsQHNOv3BaEGX4HSBhHiBVel0ce+qfHF15O\n0T63Zlp7TtxlMdEY+rPpgioSFDQVadijYzBhMAwGA1UdEwEB/wQCMAAwLAYDVR0R\nBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQM\nMAoGCCsGAQUFBwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA\n6qrAr2qp/t6K62T9Et2mUU/zfd4kJb+ekyoAim1yTFcCICb6SdVY2fg15/SXf0vE\nIvYelqtTk8FQInCEcIxvfF3m\n-----END CERTIFICATE-----\n";
const KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcCe44IBKhbw+D/s7\nBjDHOOV0g+EoxFno7VJGKhJeer2hRANCAATzyspS52vVaVgJabIRwYUrEBzTr9wW\nhBl+B0gYR4gVXpdHHvqnxxdeTtE+t2Zae07cZTHRGPqz6YIqEhQ0FWnY\n-----END PRIVATE KEY-----\n";
const TOKEN: &str = "test-only-native-https-token";
const SUBJECT: &str = "native-https-principal";
const TOOL: &str = "native_https_probe";
const ORIGIN: &str = "https://browser.example";
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Probe {
    verifier: StaticTokenVerifier,
    authentications: Arc<AtomicUsize>,
    effects: Arc<AtomicUsize>,
}

impl Probe {
    fn new() -> Self {
        Self {
            verifier: StaticTokenVerifier::new([(TOKEN, AuthContext::with_subject(SUBJECT))])
                .unwrap(),
            authentications: Arc::new(AtomicUsize::new(0)),
            effects: Arc::new(AtomicUsize::new(0)),
        }
    }
    fn counts(&self) -> (usize, usize) {
        (
            self.authentications.load(Ordering::SeqCst),
            self.effects.load(Ordering::SeqCst),
        )
    }
}

impl AuthProvider for Probe {
    fn authenticate(&self, cx: &McpContext, request: AuthRequest<'_>) -> McpResult<AuthContext> {
        self.authentications.fetch_add(1, Ordering::SeqCst);
        TokenAuthProvider::new(self.verifier.clone()).authenticate(cx, request)
    }
}

impl ToolHandler for Probe {
    fn definition(&self) -> Tool {
        Tool {
            name: TOOL.to_owned(),
            description: None,
            input_schema: json!({"type":"object"}),
            output_schema: None,
            icon: None,
            version: None,
            tags: Vec::new(),
            annotations: None,
        }
    }
    fn call(&self, cx: &McpContext, arguments: Value) -> McpResult<Vec<Content>> {
        self.effects.fetch_add(1, Ordering::SeqCst);
        if arguments["progress"] == true {
            cx.report_progress(1.0, Some("native-https-progress"));
        }
        let identity = cx.auth().unwrap_or_else(AuthContext::anonymous);
        Ok(vec![Content::text(
            json!({"subject":identity.subject,"arguments":arguments}).to_string(),
        )])
    }
}

fn acceptor() -> TlsAcceptor {
    TlsAcceptor::builder(
        CertificateChain::from_pem(LEAF).unwrap(),
        PrivateKey::from_pem(KEY).unwrap(),
    )
    .alpn_protocols(vec![b"http/1.1".to_vec()])
    .build()
    .unwrap()
}

fn connector(trusted: bool, protocols: Vec<Vec<u8>>) -> TlsConnector {
    let builder = TlsConnector::builder().alpn_protocols(protocols);
    let builder = if trusted {
        builder.add_root_certificate(&Certificate::from_pem(ROOT).unwrap().remove(0))
    } else {
        // The ordinary public roots intentionally do not include the test CA.
        // An empty root store is rejected at builder time, not over the wire.
        builder.with_webpki_roots()
    };
    builder
        .build()
        .unwrap()
        .with_handshake_timeout(EXCHANGE_TIMEOUT)
}

fn policy() -> HttpSecurityPolicy {
    HttpSecurityPolicy::new(
        HttpEndpointConfig::new("/mcp", HttpAdmissionLimits::new(32, 8192, 65536).unwrap())
            .unwrap(),
        "https://localhost",
        vec![ORIGIN.to_owned()],
    )
    .unwrap()
    .with_resource_metadata(
        ProtectedResourceMetadata::new(vec!["https://issuer.example/tenant".to_owned()]).unwrap(),
    )
    .unwrap()
}

fn request(sse: bool) -> HttpRequest {
    let mut meta = json!({
        "io.modelcontextprotocol/protocolVersion":FINAL_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities":{},
    });
    if sse {
        meta["progressToken"] = json!("tls-progress-owner");
    }
    HttpRequest::new(HttpMethod::Post, "/mcp")
        .with_header("host", "localhost")
        .with_header("origin", ORIGIN)
        .with_header("authorization", format!("Bearer {TOKEN}"))
        .with_header("content-type", "application/json")
        .with_header("accept", if sse { "text/event-stream" } else { "application/json" })
        .with_header("mcp-protocol-version", FINAL_PROTOCOL_VERSION)
        .with_header("mcp-method", "tools/call")
        .with_header("mcp-name", TOOL)
        .with_body(serde_json::to_vec(&json!({
            "jsonrpc":"2.0", "id":17, "method":"tools/call", "params":{
                "name":TOOL, "arguments":{"echo":"TLS: 世界 + %2F", "progress":sse}, "_meta":meta,
            },
        })).unwrap())
}

struct Running {
    address: SocketAddr,
    operator: HttpOperatorHandle,
    owner: Cx,
    task: Option<TaskHandle<McpResult<HttpServerShutdown>>>,
}

impl Running {
    async fn start(cx: &Cx, probe: &Probe, handshake: Duration) -> Self {
        let server = Server::new("native-https", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .build();
        Self::configured(cx, server, policy(), handshake).await
    }

    async fn configured(
        cx: &Cx,
        server: Server,
        policy: HttpSecurityPolicy,
        handshake: Duration,
    ) -> Self {
        Self::with_limits(
            cx,
            server,
            policy,
            SecuredHttpIoLimits::default()
                .with_handshake_timeout(handshake)
                .unwrap(),
        )
        .await
    }

    async fn with_limits(
        cx: &Cx,
        server: Server,
        policy: HttpSecurityPolicy,
        limits: SecuredHttpIoLimits,
    ) -> Self {
        let bound = Box::pin(server.bind_secured_https(cx, "127.0.0.1:0", policy, acceptor()))
            .await
            .unwrap()
            .with_io_limits(limits);
        assert!(bound.is_https());
        let address = bound.local_addr().unwrap();
        let operator = bound.operator_handle();
        let (sender, mut receiver) = asupersync::channel::oneshot::channel();
        let task = cx
            .spawn(move |server_cx| async move {
                let _ = sender.send_blocking(server_cx.clone());
                Box::pin(bound.serve(&server_cx)).await
            })
            .unwrap();
        let owner = receiver.recv(cx).await.unwrap();
        Self {
            address,
            operator,
            owner,
            task: Some(task),
        }
    }

    async fn stop(mut self, cx: &Cx) {
        self.owner
            .cancel_with(CancelKind::User, Some("native HTTPS test complete"));
        // Retain the handle in self until join returns. Panic/abandonment still
        // requests cancellation via Drop, and the enclosing test owns the region.
        asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
            let shutdown = self.task.as_mut().unwrap().join(cx).await.unwrap().unwrap();
            self.task = None;
            if let HttpServerShutdown::Nonquiescent(shutdown) = shutdown {
                shutdown.settle(cx).await.unwrap();
            }
        })
        .await
        .expect("listener and handshake children must settle within the test bound");
        assert!(
            cx.checkpoint().is_ok(),
            "listener shutdown must not cancel its caller"
        );
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.owner
            .cancel_with(CancelKind::User, Some("native HTTPS test owner dropped"));
    }
}

fn encode(request: HttpRequest) -> Vec<u8> {
    let mut bytes =
        format!("{} {} HTTP/1.1\r\n", request.method.as_str(), request.path).into_bytes();
    for (name, value) in request.headers {
        if !name.eq_ignore_ascii_case("content-length") && !name.eq_ignore_ascii_case("connection")
        {
            bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    bytes.extend_from_slice(
        format!(
            "content-length: {}\r\nconnection: close\r\n\r\n",
            request.body.len()
        )
        .as_bytes(),
    );
    bytes.extend_from_slice(&request.body);
    bytes
}

async fn exchange(cx: &Cx, address: SocketAddr, request: HttpRequest) -> Result<Vec<u8>, String> {
    exchange_bytes(cx, address, encode(request)).await
}

async fn exchange_bytes(cx: &Cx, address: SocketAddr, request: Vec<u8>) -> Result<Vec<u8>, String> {
    asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
        let tcp = TcpStream::connect(address)
            .await
            .map_err(|_| "TCP connect failed")?;
        let mut stream = connector(true, vec![b"http/1.1".to_vec()])
            .connect("localhost", tcp)
            .await
            .map_err(|_| "verified TLS handshake failed")?;
        if stream.alpn_protocol() != Some(b"http/1.1".as_slice()) {
            return Err("HTTP/1.1 was not negotiated".to_owned());
        }
        stream
            .write_all(&request)
            .await
            .map_err(|_| "HTTPS request write failed")?;
        stream
            .flush()
            .await
            .map_err(|_| "HTTPS request flush failed")?;
        // Never half-close the request side to unblock the response: the SSE
        // writer must make progress while its own peer-read future is pending.
        let mut response = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let count = stream
                .read(&mut chunk)
                .await
                .map_err(|_| "HTTPS response read failed")?;
            if count == 0 {
                break;
            }
            if response.len() + count > 256 * 1024 {
                return Err("HTTPS response exceeds test bound".to_owned());
            }
            response.extend_from_slice(&chunk[..count]);
        }
        Ok(response)
    })
    .await
    .map_err(|_| "HTTPS exchange exceeded test deadline".to_owned())?
}

fn decode_wire(bytes: &[u8]) -> HttpResponse {
    let end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("complete response head");
    let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let mut response = HttpResponse::new(HttpStatus(status));
    // `HttpResponse::new` presets a JSON content-type; decode only what the wire carried.
    response.headers.clear();
    for line in lines {
        let (name, value) = line.split_once(':').unwrap();
        assert!(
            response
                .headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                .is_none(),
            "duplicate response header {name}"
        );
    }
    let mut body = &bytes[end + 4..];
    if response
        .headers
        .get("transfer-encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
    {
        loop {
            let end = body
                .windows(2)
                .position(|window| window == b"\r\n")
                .unwrap();
            let size =
                usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
            body = &body[end + 2..];
            if size == 0 {
                assert_eq!(body, b"\r\n", "exact terminal chunk, without truncation");
                break;
            }
            assert!(size <= body.len().saturating_sub(2));
            response.body.extend_from_slice(&body[..size]);
            assert_eq!(&body[size..size + 2], b"\r\n");
            body = &body[size + 2..];
        }
    } else {
        response.body = body.to_vec();
        if let Some(length) = response.headers.get("content-length") {
            assert_eq!(length.parse::<usize>().unwrap(), response.body.len());
        }
    }
    response
}

fn success(response: &HttpResponse, sse: bool) {
    assert_eq!(response.status.0, 200);
    assert_eq!(response.headers["access-control-allow-origin"], ORIGIN);
    assert!(!response.headers.contains_key("mcp-session-id"));
    let messages: Vec<Value> = if sse {
        assert!(response.headers["content-type"].starts_with("text/event-stream"));
        String::from_utf8(response.body.clone())
            .unwrap()
            .replace("\r\n", "\n")
            .split("\n\n")
            .filter_map(|event| {
                let data = event
                    .lines()
                    .filter_map(|line| line.strip_prefix("data:"))
                    .map(str::trim_start)
                    .collect::<Vec<_>>()
                    .join("\n");
                if data.is_empty() {
                    None
                } else {
                    Some(serde_json::from_str(&data).unwrap())
                }
            })
            .collect()
    } else {
        assert!(response.headers["content-type"].starts_with("application/json"));
        vec![serde_json::from_slice(&response.body).unwrap()]
    };
    let terminals: Vec<_> = messages
        .iter()
        .filter(|message| message.get("id") == Some(&json!(17)))
        .collect();
    assert_eq!(terminals.len(), 1);
    let terminal = terminals[0];
    assert!(terminal.get("error").is_none());
    let payload: Value =
        serde_json::from_str(terminal["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        payload,
        json!({"subject":SUBJECT,"arguments":{"echo":"TLS: 世界 + %2F","progress":sse}})
    );
    if sse {
        let progress: Vec<_> = messages
            .iter()
            .enumerate()
            .filter(|(_, message)| message["method"] == "notifications/progress")
            .collect();
        assert_eq!(progress.len(), 1);
        assert_eq!(
            progress[0].1["params"]["progressToken"],
            "tls-progress-owner"
        );
        assert!(
            progress[0].0 < messages.len() - 1,
            "progress must precede the terminal response"
        );
        assert_eq!(messages.last().unwrap()["id"], 17);
    }
}

fn run<F, Fut>(scenario: F)
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .blocking_threads(1, 4)
        .build()
        .unwrap()
        .block_on(async move {
            let parent = Cx::current().unwrap();
            let mut task = parent.spawn(scenario).unwrap();
            task.join(&parent).await.unwrap();
        });
}

#[test]
fn https_native_authenticated_json_and_sse_preserve_principal_progress_and_payload() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_secs(10)).await;
        let json = exchange(&cx, running.address, request(false)).await;
        let sse = exchange(&cx, running.address, request(true)).await;
        running.stop(&cx).await;
        success(&decode_wire(&json.unwrap()), false);
        success(&decode_wire(&sse.unwrap()), true);
        assert_eq!(probe.counts(), (2, 2));
    });
}

fn subscription_request() -> HttpRequest {
    HttpRequest::new(HttpMethod::Post, "/mcp")
        .with_header("host", "localhost")
        .with_header("origin", ORIGIN)
        .with_header("authorization", format!("Bearer {TOKEN}"))
        .with_header("content-type", "application/json")
        .with_header("accept", "text/event-stream")
        .with_header("mcp-protocol-version", FINAL_PROTOCOL_VERSION)
        .with_header("mcp-method", "subscriptions/listen")
        .with_body(
            serde_json::to_vec(&json!({
                "jsonrpc":"2.0", "id":947, "method":"subscriptions/listen",
                "params": {
                    "notifications":{"toolsListChanged":true},
                    "_meta":{
                        "io.modelcontextprotocol/protocolVersion":FINAL_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities":{},
                    },
                },
            }))
            .unwrap(),
        )
}

async fn subscription_wire_prefix<R: AsyncRead + Unpin>(reader: &mut R, ending: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(ending) {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte).await.unwrap();
        bytes.push(byte[0]);
        assert!(bytes.len() <= 8192, "bounded subscription response head");
    }
    bytes
}

async fn subscription_wire_chunk<R: AsyncRead + Unpin>(cx: &Cx, reader: &mut R) -> Vec<u8> {
    asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
        let size = subscription_wire_prefix(reader, b"\r\n").await;
        let size = usize::from_str_radix(std::str::from_utf8(&size[..size.len() - 2]).unwrap(), 16)
            .unwrap();
        assert!(size <= 8192, "bounded subscription SSE chunk");
        let mut bytes = vec![0_u8; size + 2];
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes[size..], b"\r\n");
        bytes.truncate(size);
        bytes
    })
    .await
    .expect("subscription chunk must meet its read deadline")
}

fn subscription_wire_notification(bytes: &[u8]) -> Value {
    let frame = std::str::from_utf8(bytes).unwrap();
    assert!(frame.starts_with("event: message\n"));
    assert!(frame.ends_with("\n\n"));
    assert!(
        !frame
            .lines()
            .any(|line| line.starts_with("id:") || line.starts_with("retry:"))
    );
    let data = frame
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .collect::<Vec<_>>();
    assert_eq!(data.len(), 1);
    serde_json::from_str(data[0]).unwrap()
}

#[test]
fn https_native_subscription_keepalives_preserve_quiet_stream_and_graceful_terminal() {
    run(|cx| async move {
        for enabled in [true, false] {
            let probe = Probe::new();
            let server =
                Server::new("https-subscription-keepalive", "1")
                    .protocol_policy(ProtocolPolicy::ModernOnly)
                    .unwrap()
                    .http_config(HttpServerConfig::new().subscription_keepalive_interval(
                        enabled.then_some(Duration::from_millis(40)),
                    ))
                    .auth_provider(probe.clone())
                    .tool(probe.clone())
                    .build();
            let running = Running::configured(&cx, server, policy(), EXCHANGE_TIMEOUT).await;
            let tcp = TcpStream::connect(running.address).await.unwrap();
            let mut peer = connector(true, vec![b"http/1.1".to_vec()])
                .connect("localhost", tcp)
                .await
                .unwrap();
            peer.write_all(&encode(subscription_request()))
                .await
                .unwrap();
            peer.flush().await.unwrap();
            let head = asupersync::time::timeout(
                cx.now(),
                EXCHANGE_TIMEOUT,
                subscription_wire_prefix(&mut peer, b"\r\n\r\n"),
            )
            .await
            .unwrap();
            assert!(head.starts_with(b"HTTP/1.1 200"));
            assert!(
                String::from_utf8(head)
                    .unwrap()
                    .to_ascii_lowercase()
                    .contains("content-type: text/event-stream")
            );
            let acknowledgement =
                subscription_wire_notification(&subscription_wire_chunk(&cx, &mut peer).await);
            assert_eq!(
                acknowledgement["method"],
                "notifications/subscriptions/acknowledged"
            );
            assert_eq!(
                acknowledgement["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
                947
            );
            if enabled {
                for _ in 0..2 {
                    assert_eq!(
                        subscription_wire_chunk(&cx, &mut peer).await,
                        b": keepalive\n\n"
                    );
                }
            } else {
                let mut byte = [0_u8; 1];
                assert!(
                    asupersync::time::timeout(
                        cx.now(),
                        Duration::from_millis(200),
                        peer.read(&mut byte),
                    )
                    .await
                    .is_err(),
                    "disabled keepalives must leave a quiet stream open and silent"
                );
            }
            assert_eq!(
                OperatorSnapshot::capture(&running.operator)
                    .unwrap()
                    .connections()
                    .active,
                1
            );
            running
                .owner
                .cancel_with(CancelKind::User, Some("HTTPS subscription terminal"));
            let mut terminal_seen = false;
            let mut closed = false;
            for _ in 0..16 {
                let bytes = subscription_wire_chunk(&cx, &mut peer).await;
                if bytes.is_empty() {
                    assert!(terminal_seen);
                    closed = true;
                    break;
                }
                assert!(
                    !terminal_seen,
                    "neither heartbeat nor data may follow the terminal"
                );
                if bytes == b": keepalive\n\n" {
                    assert!(enabled);
                    continue;
                }
                let terminal = subscription_wire_notification(&bytes);
                assert_eq!(terminal["method"], "notifications/cancelled");
                assert_eq!(terminal["params"]["requestId"], 947);
                assert_eq!(
                    terminal["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
                    947
                );
                assert!(terminal.get("result").is_none());
                terminal_seen = true;
            }
            assert!(closed);
            drop(peer);
            running.stop(&cx).await;
            assert_eq!(probe.counts(), (1, 0));
        }
    });
}

#[test]
fn https_native_subscription_revocation_stops_idle_keepalives_and_releases_capacity() {
    run(|cx| async move {
        let probe = Probe::new();
        let server = Server::new("https-subscription-revocation", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .http_config(
                HttpServerConfig::new()
                    .subscription_keepalive_interval(Some(Duration::from_millis(40))),
            )
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .build();
        let running = Running::configured(&cx, server, policy(), EXCHANGE_TIMEOUT).await;
        let tcp = TcpStream::connect(running.address).await.unwrap();
        let mut peer = connector(true, vec![b"http/1.1".to_vec()])
            .connect("localhost", tcp)
            .await
            .unwrap();
        peer.write_all(&encode(subscription_request()))
            .await
            .unwrap();
        peer.flush().await.unwrap();
        let head = asupersync::time::timeout(
            cx.now(),
            EXCHANGE_TIMEOUT,
            subscription_wire_prefix(&mut peer, b"\r\n\r\n"),
        )
        .await
        .unwrap();
        assert!(head.starts_with(b"HTTP/1.1 200"));
        assert_eq!(
            subscription_wire_notification(&subscription_wire_chunk(&cx, &mut peer).await)["method"],
            "notifications/subscriptions/acknowledged",
        );
        assert_eq!(
            subscription_wire_chunk(&cx, &mut peer).await,
            b": keepalive\n\n"
        );
        assert!(probe.verifier.revoke_token(TOKEN).unwrap());
        let buffered = asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
            let mut buffered = Vec::new();
            let mut bytes = [0_u8; 1024];
            loop {
                match peer.read(&mut bytes).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        buffered.extend_from_slice(&bytes[..count]);
                        assert!(
                            buffered.len() <= 8192,
                            "revoked stream kept producing output"
                        );
                    }
                }
            }
            buffered
        })
        .await
        .expect("revoked quiet stream must close without another application event");
        // Bytes committed before revocation can already be in the socket. A
        // revoked partial write may also leave an incomplete last comment.
        // The per-poll guard tests separately prove that it never resumes.
        let comment = b"D\r\n: keepalive\n\n\r\n";
        assert!(
            buffered
                .iter()
                .enumerate()
                .all(|(index, byte)| *byte == comment[index % comment.len()]),
            "revoked stream delivered something other than buffered comment bytes",
        );
        wait_operator(&running.operator, |snapshot| {
            snapshot.connections().active == 0
        })
        .await;
        assert!(running.owner.checkpoint().is_ok());
        drop(peer);
        running.stop(&cx).await;
        assert_eq!(probe.counts(), (1, 0));
    });
}

#[test]
fn native_http_and_https_reject_zero_subscription_keepalive_before_binding() {
    run(|cx| async move {
        let make_server = || {
            Server::new("invalid-keepalive", "1")
                .protocol_policy(ProtocolPolicy::ModernOnly)
                .unwrap()
                .http_config(
                    HttpServerConfig::new().subscription_keepalive_interval(Some(Duration::ZERO)),
                )
                .build()
        };
        let ordinary = make_server().bind_http(&cx, "127.0.0.1:0").await;
        let secured = Box::pin(make_server().bind_secured_http(&cx, "127.0.0.1:0", policy())).await;
        let tls =
            Box::pin(make_server().bind_secured_https(&cx, "127.0.0.1:0", policy(), acceptor()))
                .await;
        for error in [
            ordinary.err().unwrap(),
            secured.err().unwrap(),
            tls.err().unwrap(),
        ] {
            assert!(error.message.contains("keepalive interval must be nonzero"));
        }
        assert!(cx.checkpoint().is_ok());
    });
}

#[test]
fn https_native_enterprise_declaration_preserves_core_dispatch_without_rpc_descriptor() {
    const ENTERPRISE: &str = "io.modelcontextprotocol/enterprise-managed-authorization";

    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_secs(10)).await;
        let declared = |method: &str| {
            let mut request = request(false).with_header("mcp-method", method).with_body(
                serde_json::to_vec(&json!({
                    "jsonrpc":"2.0", "id":17, "method":method,
                    "params":{"_meta":{
                        "io.modelcontextprotocol/protocolVersion":FINAL_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities":{
                            "extensions":{ENTERPRISE:{}}
                        }
                    }}
                }))
                .unwrap(),
            );
            request.headers.remove("mcp-name");
            request
        };
        let discovery = exchange(&cx, running.address, declared("server/discover")).await;
        let listed = exchange(&cx, running.address, declared("tools/list")).await;
        // An identical declaration cannot replace bearer authentication.
        let mut unauthenticated = declared("tools/list");
        unauthenticated.headers.remove("authorization");
        let refused = exchange(&cx, running.address, unauthenticated).await;
        let recovered = exchange(&cx, running.address, declared("tools/list")).await;
        running.stop(&cx).await;

        let discovery = decode_wire(&discovery.unwrap());
        assert_eq!(discovery.status.0, 200);
        let discovery: Value = serde_json::from_slice(&discovery.body).unwrap();
        assert_eq!(discovery["result"]["resultType"], "complete");
        assert!(discovery.get("error").is_none());
        assert!(
            discovery["result"]["capabilities"]
                .get("extensions")
                .and_then(|extensions| extensions.get(ENTERPRISE))
                .is_none(),
            "an authorization declaration does not install an RPC descriptor"
        );
        for bytes in [listed.unwrap(), recovered.unwrap()] {
            let response = decode_wire(&bytes);
            assert_eq!(response.status.0, 200);
            let response: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(response["result"]["resultType"], "complete");
            assert!(
                response["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|tool| tool["name"] == TOOL)
            );
        }
        assert_eq!(decode_wire(&refused.unwrap()).status.0, 401);
        assert_eq!(probe.effects.load(Ordering::SeqCst), 0);
    });
}

#[cfg(feature = "enterprise-auth")]
mod enterprise_resource {
    use super::*;
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use fastmcp_core::{CanonicalHttpUrl, CanonicalResourceId, CanonicalResourceIdPolicy};
    use fastmcp_server::auth::enterprise::{
        ENTERPRISE_AUTHORIZATION_EXTENSION_ID, EnterpriseResourceConfiguration,
        EnterpriseResourcePolicy,
    };
    use fastmcp_server::providers::jwt_resource::{AcceptedAudienceId, AcceptedAudiencePolicy};
    use fastmcp_server::providers::{JwtResourcePolicy, JwtResourceVerifier};
    use ring::rand::SystemRandom;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    // TEST ONLY: the same public fixture used by JwtResourceVerifier's signed
    // known-answer tests. It is not related to the listener's TLS identity.
    const SIGNING_KEY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3wxLvB3SX9fKLLBY8rXXENHK3d78DfxpG7Uq1q9RbtvOHs2m/iU4p0xqHeD35ZG4FGXdzhQWtfp4ydwdqd098z5JHMWyR5naVmF37sykkkNSyBKA6eRYfurtlep9GVlrjpTbqEvo6777nSL9Ozq6hUzU4fPdmk8U1yZ/prSbiDbUcH8HgrgoOHfBM0vg9bM8EVtpKJtwjc1sAfG96k2TEB5tRSCaolhkpMpXdHF6zCZukHvK1DrLVpUvYlgrPfIfucb/8Ws4WxNMOg7M36actazuged0lVpNpbRNHIg+Wss+wUsRKgXhDCAlmWivcyhoLM+Jj5dnWZpeqNE4J6cXBAgMBAAECgf9ofHL3lrWk8iPHHnpGZhrgRTI1P9FMm6jFS4d/ZQSKYax3LHyke94FyhL7lFMoywIDxEc3WBuyWpx49VUyJET+Ish50pB5JSGoTcqio2xxbiiCUD8LAG6j+/kx6ldGFzP23Koszj2Z5VgXCjY9CSgicr2AMQ47NSqdOtfCdsH1Jf4A2D8U6sLFR1FDKZVie5SiZC41/91897QyySDdxEO2bbxb4ZA47EBF+dfQyEXtXDJ34oBrncVepELv9B5hWu+Z4Uf5DK78Ww8NiU1U+bLVIL5yreK/UaHgVgEJQepTKAzTr4OMT0ZXTAZT5OfoMKmWbq6iQ5mukU8rLUg1xLECgYEA8g2q98V+XvyZQ5kFI/Skj6bxwbRw+mr0SbrWoCSP0VOV4gQ5ED7VnPwGFW8GPR3nqA4Rdx9qul7kttHQnEpbYgk4A2NTRzgqWeu0dfOS2+u+UB44SstamiZfxbNKzLHayJzPMZSZMq2fJhNs8FQtGa3ES3qRJavSOtB34meI4HECgYEAwlmY9AEthueuEaU4ZDHNeYaNwv+TO8QAixl6lj2vztTmVAAFOL7aXNWb+WCQ3SyyDkSty/Kk19e+e5s496keZLxUbyTsboP2LTu0H+45gIUkDAVp/ACXK5dOJT4Vj3jjPUuY9R3CxXvIUEDuzN2hmxTVOq7y53u71sYx5mRn4lECgYEAmNq8vp7/AKjveFqnfl89lGHOhY6XUew8vFq6soKkN4JbQlF8X5/ucaZNiTeFbw71fZD0wo8abPsD39d7r1bdgnlj3+/XZUA4rnREj7/zW+HxWtLapZDpdDMLg+OHNuCR0uIDjcHTRMeTmw3lW5csq+yp6yhJhMqOhgmjy1uqemECgYEAtNeWQYZPDLbL/FNW87R709bmVkpmgDhToRtmPCLOUpE8eXFDapf8rGF/rz6xzXxnemthpOL1jHqOHopDKgBN7cJodrtO3U8hZNmnNAcBrps0/ZKUGg+ams9BwdnRSh1cpY6Ql5THxeb2b+bbzfl1BM8P0nk0QT2bfbASgqVvHOECgYEA2D+89N+YGmI052k8Ow/QBjB/IBhO90syi3TvinbK4B2Y1wQDqt7f50lPvWzoUYFH0cq8RlroCou71gkiBxFnd7BFHVDFuyA24o7sPctQ322KMty/eSHXwQugJRRylNBXFvJXrIhfdiV+OvZ9NVXTESeVT0x5eGAI+1QTdjZCKiQ=";
    const MODULUS: &str = "t8MS7wd0l_XyiywWPK11xDRyt3e_A38aRu1KtavUW7bzh7Npv4lOKdMah3g9-WRuBRl3c4UFrX6eMncHandPfM-SRzFskeZ2lZhd-7MpJJDUsgSgOnkWH7q7ZXqfRlZa46U26hL6Ou--50i_Ts6uoVM1OHz3ZpPFNcmf6a0m4g21HB_B4K4KDh3wTNL4PWzPBFbaSibcI3NbAHxvepNkxAebUUgmqJYZKTKV3RxeswmbpB7ytQ6y1aVL2JYKz3yH7nG__FrOFsTTDoOzN-mnLWs7oHndJVaTaW0TRyIPlrLPsFLESoF4QwgJZlor3MoaCzPiY-XZ1maXqjROCenFwQ";
    const ISSUER: &str = "https://issuer.example/tenant";
    const RESOURCE: &str = "https://localhost/mcp";
    const AUDIENCE: &str = "urn:example:enterprise-api";

    fn configuration(generation: u64) -> EnterpriseResourceConfiguration {
        let endpoint = CanonicalHttpUrl::parse(RESOURCE).unwrap();
        EnterpriseResourceConfiguration {
            idp_issuer: "https://idp.example".to_owned(),
            idp_token_endpoint: "https://idp.example/token".to_owned(),
            resource_as_issuer: ISSUER.to_owned(),
            resource_as_token_endpoint: "https://issuer.example/tenant/token".to_owned(),
            resource: CanonicalResourceId::parse_for_endpoint(
                RESOURCE,
                &endpoint,
                CanonicalResourceIdPolicy::default(),
            )
            .unwrap(),
            policy_generation: generation,
            idp_metadata_generation: generation,
            resource_as_metadata_generation: generation,
        }
    }

    fn documents() -> [Vec<u8>; 2] {
        [
            serde_json::to_vec(&json!({
                "issuer":"https://idp.example", "token_endpoint":"https://idp.example/token",
                "grant_types_supported":["urn:ietf:params:oauth:grant-type:token-exchange"],
                "identity_chaining_requested_token_types_supported":["urn:ietf:params:oauth:token-type:id-jag"]
            })).unwrap(),
            serde_json::to_vec(&json!({
                "issuer":ISSUER, "token_endpoint":"https://issuer.example/tenant/token",
                "authorization_grant_profiles_supported":["urn:ietf:params:oauth:grant-profile:id-jag"],
                "grant_types_supported":["urn:ietf:params:oauth:grant-type:jwt-bearer"]
            })).unwrap(),
        ]
    }

    fn verifier() -> JwtResourceVerifier {
        let audiences = AcceptedAudiencePolicy::new(
            ISSUER,
            configuration(1).resource,
            "enterprise-test-verifier",
            "enterprise-test-deployment",
            1,
            [AcceptedAudienceId::new(AUDIENCE).unwrap()],
        )
        .unwrap();
        let policy =
            JwtResourcePolicy::new(ISSUER, RESOURCE, Duration::from_secs(3600), Duration::ZERO)
                .unwrap()
                .with_accepted_audiences(audiences)
                .unwrap();
        JwtResourceVerifier::new(
            policy,
            &serde_json::to_vec(&json!({"keys":[{
                "kty":"RSA", "alg":"RS256", "use":"sig", "kid":"enterprise-access",
                "n":MODULUS, "e":"AQAB"
            }]}))
            .unwrap(),
        )
        .unwrap()
    }

    fn signed(typ: &str, issuer: &str, audience: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let key = RsaKeyPair::from_pkcs8(&STANDARD.decode(SIGNING_KEY).unwrap()).unwrap();
        let header = json!({"alg":"RS256", "kid":"enterprise-access", "typ":typ});
        let claims = json!({
            "iss":issuer, "aud":audience, "sub":SUBJECT, "client_id":"enterprise-native-client",
            "iat":now - 10, "exp":now + 300, "jti":"enterprise-native-test-token", "scope":"tools:read"
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let mut signature = vec![0_u8; 256];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("Bearer {input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn declared(authorization: &str, settings: Option<Value>) -> HttpRequest {
        let request = request(false).with_header("authorization", authorization);
        let mut body: Value = serde_json::from_slice(&request.body).unwrap();
        if let Some(settings) = settings {
            body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"] =
                json!({ENTERPRISE_AUTHORIZATION_EXTENSION_ID:settings});
        }
        request.with_body(serde_json::to_vec(&body).unwrap())
    }

    #[test]
    fn https_native_enterprise_resource_enforces_signed_token_overlay_and_live_revocation() {
        run(|cx| async move {
            let documents = documents();
            let deadline = Instant::now() + Duration::from_secs(120);
            let mut owner = EnterpriseResourcePolicy::new(
                configuration(1),
                &documents[0],
                &documents[1],
                deadline,
                deadline,
            )
            .unwrap();
            let provider = owner.provider(verifier()).unwrap();
            let probe = Probe::new();
            let server = Server::new("enterprise-resource", "1")
                .protocol_policy(ProtocolPolicy::ModernOnly)
                .unwrap()
                .auth_provider(provider)
                .tool(probe.clone())
                .build();
            let running = Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
            let token = signed("at+jwt", ISSUER, AUDIENCE);
            let accepted = exchange(&cx, running.address, declared(&token, Some(json!({}))))
                .await
                .unwrap();
            success(&decode_wire(&accepted), false);
            assert_eq!(probe.effects.load(Ordering::SeqCst), 1);
            for rejected in [
                declared(&token, None),
                declared(&token, Some(Value::Null)),
                declared(&token, Some(json!({"enabled":true}))),
                declared(
                    &signed("oauth-id-jag+jwt", ISSUER, AUDIENCE),
                    Some(json!({})),
                ),
                declared(&signed("JWT", ISSUER, AUDIENCE), Some(json!({}))),
                declared(
                    &signed("at+jwt", "https://idp.example", AUDIENCE),
                    Some(json!({})),
                ),
                declared(
                    &signed("at+jwt", ISSUER, "urn:example:another-api"),
                    Some(json!({})),
                ),
            ] {
                let rejected = exchange(&cx, running.address, rejected).await.unwrap();
                assert_eq!(decode_wire(&rejected).status.0, 401);
                assert_eq!(probe.effects.load(Ordering::SeqCst), 1);
            }
            let duplicate = declared(&token, Some(json!({})));
            let body = String::from_utf8(duplicate.body.clone()).unwrap().replace(
                "\"extensions\":{",
                &format!("\"extensions\":{{\"{ENTERPRISE_AUTHORIZATION_EXTENSION_ID}\":{{}},"),
            );
            let rejected = exchange(&cx, running.address, duplicate.with_body(body.into_bytes()))
                .await
                .unwrap();
            assert_eq!(decode_wire(&rejected).status.0, 400);
            assert_eq!(probe.effects.load(Ordering::SeqCst), 1);

            // A bad administrative refresh leaves the old policy operational.
            assert!(
                owner
                    .replace(
                        configuration(1),
                        &documents[0],
                        &documents[1],
                        deadline,
                        deadline
                    )
                    .is_err()
            );
            let recovered = exchange(&cx, running.address, declared(&token, Some(json!({}))))
                .await
                .unwrap();
            success(&decode_wire(&recovered), false);
            assert_eq!(probe.effects.load(Ordering::SeqCst), 2);
            owner.revoke();
            let revoked = exchange(&cx, running.address, declared(&token, Some(json!({}))))
                .await
                .unwrap();
            assert_eq!(decode_wire(&revoked).status.0, 401);
            assert_eq!(probe.effects.load(Ordering::SeqCst), 2);
            owner
                .replace(
                    configuration(2),
                    &documents[0],
                    &documents[1],
                    deadline,
                    deadline,
                )
                .unwrap();
            let renewed = exchange(&cx, running.address, declared(&token, Some(json!({}))))
                .await
                .unwrap();
            success(&decode_wire(&renewed), false);
            assert_eq!(probe.effects.load(Ordering::SeqCst), 3);
            drop(owner);
            let abandoned = exchange(&cx, running.address, declared(&token, Some(json!({}))))
                .await
                .unwrap();
            assert_eq!(decode_wire(&abandoned).status.0, 401);
            assert_eq!(probe.effects.load(Ordering::SeqCst), 3);
            running.stop(&cx).await;
        });
    }
}

#[test]
fn https_native_credential_and_origin_refusals_leave_handler_state_unchanged() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_secs(10)).await;
        let baseline = exchange(&cx, running.address, request(false)).await;
        let before = probe.counts();
        let mut missing = request(true);
        missing.headers.remove("authorization");
        let wrong = exchange(
            &cx,
            running.address,
            request(false).with_header("authorization", "Bearer wrong"),
        )
        .await;
        let missing = exchange(&cx, running.address, missing).await;
        let after_credentials = probe.counts();
        let forbidden = exchange(
            &cx,
            running.address,
            request(true).with_header("origin", "https://attacker.example"),
        )
        .await;
        let after_origin = probe.counts();
        let reaccepted = exchange(&cx, running.address, request(false)).await;
        running.stop(&cx).await;
        success(&decode_wire(&baseline.unwrap()), false);
        for bytes in [wrong.unwrap(), missing.unwrap()] {
            let response = decode_wire(&bytes);
            assert_eq!(response.status.0, 401);
            assert!(response.headers["www-authenticate"].starts_with("Bearer"));
            assert!(!response.headers.contains_key("transfer-encoding"));
        }
        assert_eq!(
            after_credentials.1, before.1,
            "invalid credentials must not execute a handler"
        );
        assert_eq!(decode_wire(&forbidden.unwrap()).status.0, 403);
        assert_eq!(
            after_origin, after_credentials,
            "untrusted Origin must not invoke authentication"
        );
        success(&decode_wire(&reaccepted.unwrap()), false);
        assert_eq!(probe.effects.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn https_native_resource_metadata_and_preflight_use_the_same_origin_policy() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_secs(10)).await;
        let metadata =
            HttpRequest::new(HttpMethod::Get, policy().resource_metadata_path().unwrap())
                .with_header("host", "localhost")
                .with_header("origin", ORIGIN);
        let preflight = HttpRequest::new(HttpMethod::Options, "/mcp")
            .with_header("host", "localhost")
            .with_header("origin", ORIGIN)
            .with_header("access-control-request-method", "POST")
            .with_header(
                "access-control-request-headers",
                "authorization, content-type, mcp-method, mcp-name, mcp-protocol-version",
            );
        let metadata = exchange(&cx, running.address, metadata).await;
        let preflight = exchange(&cx, running.address, preflight).await;
        running.stop(&cx).await;
        let metadata = decode_wire(&metadata.unwrap());
        let preflight = decode_wire(&preflight.unwrap());
        assert_eq!(metadata.status.0, 200);
        let body: Value = serde_json::from_slice(&metadata.body).unwrap();
        assert_eq!(body["resource"], "https://localhost/mcp");
        assert_eq!(
            body["authorization_servers"],
            json!(["https://issuer.example/tenant"])
        );
        assert_eq!(preflight.status.0, 204);
        for response in [metadata, preflight] {
            assert_eq!(response.headers["access-control-allow-origin"], ORIGIN);
        }
        assert_eq!(probe.counts(), (0, 0));
    });
}

#[test]
fn https_native_tls_name_trust_and_alpn_failures_never_dispatch_mcp() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_secs(10)).await;
        let mut outcomes = Vec::new();
        for (trusted, name, protocol) in [
            (true, "wrong.example", b"http/1.1".as_slice()),
            (false, "localhost", b"http/1.1".as_slice()),
            (true, "localhost", b"h2".as_slice()),
        ] {
            let result = asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
                let stream = TcpStream::connect(running.address).await.unwrap();
                connector(trusted, vec![protocol.to_vec()])
                    .connect(name, stream)
                    .await
            })
            .await;
            outcomes.push(matches!(result, Ok(Err(_))));
        }
        let refused_counts = probe.counts();
        let accepted = exchange(&cx, running.address, request(false)).await;
        running.stop(&cx).await;
        assert_eq!(
            outcomes,
            vec![true, true, true],
            "each real handshake must reject, not merely time out"
        );
        assert_eq!(refused_counts, (0, 0));
        success(&decode_wire(&accepted.unwrap()), false);
    });
}

#[test]
fn https_native_plaintext_never_falls_back_to_http_dispatch() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_secs(10)).await;
        let plaintext = asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
            let mut stream = TcpStream::connect(running.address).await.unwrap();
            let _ = stream.write_all(&encode(request(false))).await;
            let mut bytes = [0_u8; 4096];
            match stream.read(&mut bytes).await {
                Ok(count) => bytes[..count].to_vec(),
                Err(_) => Vec::new(),
            }
        })
        .await;
        let refused_counts = probe.counts();
        let accepted = exchange(&cx, running.address, request(false)).await;
        running.stop(&cx).await;
        let bytes = plaintext.expect("plaintext must be refused within the fixed test deadline");
        assert!(!bytes.windows(5).any(|window| window == b"HTTP/"));
        assert_eq!(refused_counts, (0, 0));
        success(&decode_wire(&accepted.unwrap()), false);
    });
}

#[test]
fn https_native_stalled_handshake_does_not_serialize_healthy_clients() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_secs(30)).await;
        let stalled = TcpStream::connect(running.address).await.unwrap();
        // Give the listener a chance to begin the first handshake. The healthy
        // exchange's five-second bound is shorter than the stalled one's thirty.
        asupersync::time::sleep(cx.now(), Duration::from_millis(30)).await;
        let healthy = exchange(&cx, running.address, request(true)).await;
        drop(stalled);
        running.stop(&cx).await;
        success(&decode_wire(&healthy.unwrap()), true);
        assert_eq!(probe.counts(), (1, 1));
    });
}

#[test]
fn https_native_handshake_deadline_closes_a_stalled_socket_and_preserves_listener() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::start(&cx, &probe, Duration::from_millis(500)).await;
        let mut stalled = TcpStream::connect(running.address).await.unwrap();
        let mut byte = [0_u8; 1];
        let closed =
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, stalled.read(&mut byte)).await;
        let before = probe.counts();
        let healthy = exchange(&cx, running.address, request(false)).await;
        drop(stalled);
        running.stop(&cx).await;
        assert!(
            matches!(closed, Ok(Ok(0) | Err(_))),
            "server must close, not leave the read pending"
        );
        assert_eq!(before, (0, 0));
        success(&decode_wire(&healthy.unwrap()), false);
    });
}

#[test]
fn https_native_shutdown_settles_handshakes_without_waiting_for_their_timeout() {
    run(|cx| async move {
        let probe = Probe::new();
        let shutdown_calls = Arc::new(AtomicUsize::new(0));
        let shutdown_observer = Arc::clone(&shutdown_calls);
        let server = Server::new("native-https", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .on_shutdown(move || {
                shutdown_observer.fetch_add(1, Ordering::SeqCst);
            })
            .build();
        let running = Running::configured(&cx, server, policy(), Duration::from_secs(120)).await;
        let mut stalled = TcpStream::connect(running.address).await.unwrap();
        asupersync::time::sleep(cx.now(), Duration::from_millis(30)).await;
        assert_eq!(shutdown_calls.load(Ordering::SeqCst), 0);
        running.stop(&cx).await;
        assert_eq!(shutdown_calls.load(Ordering::SeqCst), 1);
        let mut byte = [0_u8; 1];
        let closed =
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, stalled.read(&mut byte)).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))));
        assert_eq!(probe.counts(), (0, 0));
        assert!(cx.checkpoint().is_ok());
    });
}

// Explicit test consent policy, injected through the shipped backend trait.
// No cfg(test) default approval or test-only issuer dispatch is exercised.
struct TestConsent(Arc<AtomicUsize>);

impl AuthorizationApprovalBackend for TestConsent {
    fn generation(&self) -> AuthorizationApprovalGeneration {
        AuthorizationApprovalGeneration::from_bytes([37; 32])
    }

    fn approve(&self, request: &AuthorizationApprovalRequest) -> AuthorizationApprovalDisposition {
        self.0.fetch_add(1, Ordering::SeqCst);
        let decision: AuthorizationApprovalDecision = request
            .approve(
                "native-https-owner".to_owned(),
                request.scopes().to_vec(),
                request.resource().map(str::to_owned),
                self.generation(),
            )
            .unwrap();
        AuthorizationApprovalDisposition::Approved(decision)
    }
}

fn issuer_fixture() -> (Arc<OAuthServer>, Arc<AtomicUsize>, OAuthHttpRoutes) {
    let approvals = Arc::new(AtomicUsize::new(0));
    let issuer = Arc::new(
        OAuthServer::try_with_approval_backend(
            OAuthServerConfig {
                issuer: "https://localhost/".to_owned(),
                ..Default::default()
            },
            Arc::new(TestConsent(Arc::clone(&approvals))),
        )
        .unwrap(),
    );
    let routes = OAuthHttpRoutes::new(Arc::clone(&issuer), "https://localhost/oauth").unwrap();
    (issuer, approvals, routes)
}

fn issuer_request(method: HttpMethod, path: &str, body: Vec<u8>) -> HttpRequest {
    HttpRequest::new(method, path)
        .with_header("host", "localhost")
        .with_header("origin", ORIGIN)
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_body(body)
}

fn registration_request() -> HttpRequest {
    issuer_request(HttpMethod::Post, "/oauth/register", serde_json::to_vec(&json!({
        "client_name":"native HTTPS test", "application_type":"native",
        "redirect_uris":["http://127.0.0.1:32123/callback"], "token_endpoint_auth_method":"none",
        "grant_types":["authorization_code","refresh_token"], "response_types":["code"], "scope":"mcp",
    })).unwrap()).with_header("content-type", "application/json")
}

fn oauth_form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish()
}

async fn issuer_exchange(cx: &Cx, running: &Running, request: HttpRequest) -> HttpResponse {
    let response = decode_wire(&exchange(cx, running.address, request).await.unwrap());
    assert_eq!(
        response.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    response
}

fn advertised_issuer_path(metadata: &Value, field: &str) -> String {
    let endpoint = url::Url::parse(metadata[field].as_str().expect("advertised endpoint")).unwrap();
    assert_eq!(endpoint.scheme(), "https");
    assert_eq!(endpoint.host_str(), Some("localhost"));
    assert!(endpoint.query().is_none());
    endpoint.path().to_owned()
}

#[test]
fn https_native_oauth_registration_pkce_token_refresh_and_revocation() {
    run(|cx| async move {
        let probe = Probe::new();
        let (issuer, approvals, routes) = issuer_fixture();
        let server = Server::new("native-https-issuer", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .oauth_http_routes(routes)
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .build();
        let running = Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
        let discovery = issuer_exchange(
            &cx,
            &running,
            issuer_request(
                HttpMethod::Get,
                "/.well-known/oauth-authorization-server",
                Vec::new(),
            ),
        )
        .await;
        assert_eq!(discovery.status.0, 200);
        assert_eq!(discovery.headers["content-type"], "application/json");
        let metadata: Value = serde_json::from_slice(&discovery.body).unwrap();
        assert_eq!(metadata["issuer"], "https://localhost/");
        assert_eq!(
            metadata["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        let mut registration = registration_request();
        registration.path = advertised_issuer_path(&metadata, "registration_endpoint");
        let registration = issuer_exchange(&cx, &running, registration).await;
        assert_eq!(registration.status.0, 201);
        assert_eq!(registration.headers["access-control-allow-origin"], ORIGIN);
        let registration: Value = serde_json::from_slice(&registration.body).unwrap();
        let client_id = registration["client_id"].as_str().unwrap();
        assert!(issuer.get_client(client_id).is_some());
        let authorization = oauth_form(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:32123/callback"),
            ("scope", "mcp"),
            ("resource", "https://localhost/mcp"),
            ("state", "opaque-state"),
            (
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ),
            ("code_challenge_method", "S256"),
        ]);
        let response = issuer_exchange(
            &cx,
            &running,
            issuer_request(
                HttpMethod::Get,
                &format!(
                    "{}?{authorization}",
                    advertised_issuer_path(&metadata, "authorization_endpoint")
                ),
                Vec::new(),
            ),
        )
        .await;
        assert_eq!(response.status.0, 303);
        let redirect = url::Url::parse(&response.headers["location"]).unwrap();
        let parameters: std::collections::HashMap<_, _> =
            redirect.query_pairs().into_owned().collect();
        assert_eq!(parameters["state"], "opaque-state");
        assert_eq!(parameters["iss"], "https://localhost/");
        assert_eq!(approvals.load(Ordering::SeqCst), 1);
        let token_form = oauth_form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:32123/callback"),
            ("resource", "https://localhost/mcp"),
            ("code", &parameters["code"]),
            (
                "code_verifier",
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            ),
        ]);
        let token_path = advertised_issuer_path(&metadata, "token_endpoint");
        let token_request = issuer_request(HttpMethod::Post, &token_path, token_form.into_bytes());
        let token_response = issuer_exchange(&cx, &running, token_request.clone()).await;
        assert_eq!(token_response.status.0, 200);
        let token: Value = serde_json::from_slice(&token_response.body).unwrap();
        let access = issuer
            .validate_access_token(token["access_token"].as_str().unwrap())
            .unwrap();
        assert_eq!(access.subject.as_deref(), Some("native-https-owner"));
        assert_eq!(access.resource.as_deref(), Some("https://localhost/mcp"));
        let replay = issuer_exchange(&cx, &running, token_request).await;
        assert_eq!(
            replay.status.0, 400,
            "one-use code must remain one-use on the TLS route"
        );
        let refresh = oauth_form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("resource", "https://localhost/mcp"),
            ("refresh_token", token["refresh_token"].as_str().unwrap()),
        ]);
        let refreshed = issuer_exchange(
            &cx,
            &running,
            issuer_request(HttpMethod::Post, &token_path, refresh.into_bytes()),
        )
        .await;
        assert_eq!(refreshed.status.0, 200);
        let refreshed: Value = serde_json::from_slice(&refreshed.body).unwrap();
        let access = refreshed["access_token"].as_str().unwrap();
        assert!(issuer.validate_access_token(access).is_some());
        let revoke = oauth_form(&[("client_id", client_id), ("token", access)]);
        let revoked = issuer_exchange(
            &cx,
            &running,
            issuer_request(
                HttpMethod::Post,
                &advertised_issuer_path(&metadata, "revocation_endpoint"),
                revoke.into_bytes(),
            ),
        )
        .await;
        assert_eq!(revoked.status.0, 200);
        assert!(issuer.validate_access_token(access).is_none());
        assert_eq!(
            probe.counts(),
            (0, 0),
            "issuer routes never invoke MCP authentication or tools"
        );
        success(
            &decode_wire(
                &exchange(&cx, running.address, request(false))
                    .await
                    .unwrap(),
            ),
            false,
        );
        running.stop(&cx).await;
    });
}

#[test]
fn https_native_oauth_metadata_respects_exact_tenant_capabilities_and_request_admission() {
    run(|cx| async move {
        for public in [true, false] {
            let probe = Probe::new();
            let approvals = Arc::new(AtomicUsize::new(0));
            let issuer = Arc::new(
                OAuthServer::try_with_approval_backend(
                    OAuthServerConfig {
                        issuer: "https://localhost/tenant/".to_owned(),
                        allow_public_clients: public,
                        ..Default::default()
                    },
                    Arc::new(TestConsent(Arc::clone(&approvals))),
                )
                .unwrap(),
            );
            let routes =
                OAuthHttpRoutes::new(Arc::clone(&issuer), "https://localhost/login/").unwrap();
            let path = routes.metadata_path().to_owned();
            assert_eq!(path, "/.well-known/oauth-authorization-server/tenant");
            let server = Server::new("native-https-issuer-discovery", "1")
                .protocol_policy(ProtocolPolicy::ModernOnly)
                .unwrap()
                .oauth_http_routes(routes)
                .auth_provider(probe.clone())
                .tool(probe.clone())
                .build();
            let running = Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
            let discovery = || issuer_request(HttpMethod::Get, &path, Vec::new());
            let response = issuer_exchange(&cx, &running, discovery()).await;
            assert_eq!(response.status.0, 200);
            assert_eq!(response.headers["access-control-allow-origin"], ORIGIN);
            assert!(!response.headers.contains_key("www-authenticate"));
            let metadata: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(metadata["issuer"], "https://localhost/tenant/");
            assert_eq!(
                metadata["authorization_endpoint"],
                "https://localhost/login/authorize"
            );
            assert_eq!(metadata["token_endpoint"], "https://localhost/login/token");
            assert_eq!(
                metadata["revocation_endpoint"],
                "https://localhost/login/revoke"
            );
            assert_eq!(metadata["response_types_supported"], json!(["code"]));
            assert_eq!(metadata["response_modes_supported"], json!(["query"]));
            assert_eq!(
                metadata["code_challenge_methods_supported"],
                json!(["S256"])
            );
            assert_eq!(
                metadata["authorization_response_iss_parameter_supported"],
                true
            );
            let mut methods = vec!["client_secret_basic", "client_secret_post"];
            if public {
                methods.push("none");
            }
            assert_eq!(
                metadata["token_endpoint_auth_methods_supported"],
                json!(methods)
            );
            assert_eq!(
                metadata["revocation_endpoint_auth_methods_supported"],
                json!(methods)
            );
            assert_eq!(
                metadata.get("registration_endpoint"),
                public
                    .then(|| json!("https://localhost/login/register"))
                    .as_ref()
            );
            for absent in [
                "jwks_uri",
                "userinfo_endpoint",
                "id_token_signing_alg_values_supported",
                "scopes_supported",
                "client_id_metadata_document_supported",
                "signed_metadata",
            ] {
                assert!(
                    metadata.get(absent).is_none(),
                    "unconfigured claim: {absent}"
                );
            }
            let mut wrong_method = discovery();
            wrong_method.method = HttpMethod::Post;
            for (request, expected) in [
                (
                    discovery().with_header("origin", "https://attacker.example"),
                    403,
                ),
                (discovery().with_header("host", "attacker.example"), 403),
                (wrong_method, 405),
                (
                    discovery().with_header("authorization", "Bearer irrelevant-credential"),
                    400,
                ),
                (discovery().with_body(vec![b'x']), 400),
                (
                    issuer_request(HttpMethod::Get, &format!("{path}?"), Vec::new()),
                    400,
                ),
                (
                    issuer_request(HttpMethod::Get, &format!("{path}?issuer=other"), Vec::new()),
                    400,
                ),
                (
                    issuer_request(HttpMethod::Get, &format!("{path}/"), Vec::new()),
                    404,
                ),
                (
                    issuer_request(
                        HttpMethod::Get,
                        "/.well-known/oauth-authorization-server/other",
                        Vec::new(),
                    ),
                    404,
                ),
                (
                    issuer_request(
                        HttpMethod::Get,
                        "/tenant/.well-known/oauth-authorization-server",
                        Vec::new(),
                    ),
                    404,
                ),
                (
                    issuer_request(
                        HttpMethod::Get,
                        "/.well-known/openid-configuration/tenant",
                        Vec::new(),
                    ),
                    404,
                ),
            ] {
                let response = issuer_exchange(&cx, &running, request).await;
                assert_eq!(response.status.0, expected);
                assert!(!response.headers.contains_key("www-authenticate"));
            }
            if !public {
                let mut disabled = registration_request();
                disabled.path = "/login/register".to_owned();
                assert_eq!(issuer_exchange(&cx, &running, disabled).await.status.0, 404);
            }
            assert!(issuer.list_clients().is_empty());
            assert_eq!(approvals.load(Ordering::SeqCst), 0);
            assert_eq!(probe.counts(), (0, 0));
            assert_eq!(
                issuer_exchange(&cx, &running, discovery()).await.status.0,
                200
            );
            running.stop(&cx).await;
        }
    });
}

#[test]
fn https_native_oauth_origin_host_method_and_body_refusals_preserve_issuer_state() {
    run(|cx| async move {
        let probe = Probe::new();
        let (issuer, approvals, routes) = issuer_fixture();
        let server = Server::new("native-https-issuer", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .oauth_http_routes(routes)
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .build();
        let running = Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
        assert_eq!(
            issuer_exchange(&cx, &running, registration_request())
                .await
                .status
                .0,
            201
        );
        let before = issuer.list_clients().len();
        let mut wrong_method = registration_request();
        wrong_method.method = HttpMethod::Get;
        let over_limit = vec![b' '; fastmcp_protocol::MAX_CLIENT_REGISTRATION_BYTES + 1];
        for (request, expected) in [
            (
                registration_request().with_header("origin", "https://attacker.example"),
                403,
            ),
            (
                registration_request().with_header("host", "attacker.example"),
                403,
            ),
            (wrong_method, 405),
            (registration_request().with_body(over_limit), 413),
        ] {
            let response = issuer_exchange(&cx, &running, request).await;
            assert_eq!(response.status.0, expected);
            assert_eq!(issuer.list_clients().len(), before);
            assert_eq!(approvals.load(Ordering::SeqCst), 0);
            assert_eq!(probe.counts(), (0, 0));
        }
        assert_eq!(
            issuer_exchange(&cx, &running, registration_request())
                .await
                .status
                .0,
            201
        );
        assert_eq!(issuer.list_clients().len(), before + 1);
        running.stop(&cx).await;
    });
}

#[test]
fn https_native_oauth_requires_native_tls_matching_origin_and_disjoint_routes() {
    run(|cx| async move {
        let (_, _, routes) = issuer_fixture();
        let server = || {
            Server::new("native-https-issuer", "1")
                .protocol_policy(ProtocolPolicy::ModernOnly)
                .unwrap()
                .oauth_http_routes(routes.clone())
                .build()
        };
        assert!(
            Box::pin(server().bind_secured_http(&cx, "127.0.0.1:0", policy()))
                .await
                .is_err()
        );
        let wrong_origin = HttpSecurityPolicy::new(
            HttpEndpointConfig::new("/mcp", HttpAdmissionLimits::new(32, 8192, 65536).unwrap())
                .unwrap(),
            "https://other.example",
            Vec::new(),
        )
        .unwrap();
        assert!(
            Box::pin(server().bind_secured_https(&cx, "127.0.0.1:0", wrong_origin, acceptor()))
                .await
                .is_err()
        );
        let mut configuration = fastmcp_server::HttpServerConfig::default();
        configuration.handler_config.base_path = "/oauth/token".to_owned();
        let overlap = Server::new("native-https-issuer", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .oauth_http_routes(routes)
            .http_config(configuration)
            .build();
        let overlap_policy = HttpSecurityPolicy::new(
            HttpEndpointConfig::new(
                "/oauth/token",
                HttpAdmissionLimits::new(32, 8192, 65536).unwrap(),
            )
            .unwrap(),
            "https://localhost",
            Vec::new(),
        )
        .unwrap();
        assert!(
            Box::pin(overlap.bind_secured_https(&cx, "127.0.0.1:0", overlap_policy, acceptor()))
                .await
                .is_err()
        );
    });
}

#[test]
fn https_native_oauth_missing_or_rejected_pool_never_mutates_issuer_state() {
    run(|cx| async move {
        let stopped_pool = asupersync::runtime::BlockingPool::new(0, 1);
        stopped_pool.shutdown();
        for pool in [None, Some(stopped_pool.handle())] {
            let (issuer, approvals, routes) = issuer_fixture();
            let server = Server::new("native-https-issuer", "1")
                .protocol_policy(ProtocolPolicy::ModernOnly)
                .unwrap()
                .oauth_http_routes(routes)
                .build();
            let unpooled = cx.clone().with_blocking_pool_handle(pool);
            let running =
                Running::configured(&unpooled, server, policy(), Duration::from_secs(10)).await;
            let metadata = issuer_exchange(
                &cx,
                &running,
                issuer_request(
                    HttpMethod::Get,
                    "/.well-known/oauth-authorization-server",
                    Vec::new(),
                ),
            )
            .await;
            assert_eq!(
                metadata.status.0, 200,
                "immutable discovery does not need an issuer worker"
            );
            let metadata: Value = serde_json::from_slice(&metadata.body).unwrap();
            assert_eq!(metadata["issuer"], "https://localhost/");
            let response = issuer_exchange(&cx, &running, registration_request()).await;
            assert_eq!(response.status.0, 503);
            assert_eq!(response.headers["access-control-allow-origin"], ORIGIN);
            assert!(!response.headers.contains_key("www-authenticate"));
            assert!(issuer.list_clients().is_empty());
            assert_eq!(approvals.load(Ordering::SeqCst), 0);
            running.stop(&cx).await;
        }
        assert!(stopped_pool.shutdown_and_wait(Duration::from_secs(1)));
    });
}

#[test]
fn https_native_oauth_pipelining_and_incomplete_body_fail_uncacheably_before_dispatch() {
    run(|cx| async move {
        let (issuer, approvals, routes) = issuer_fixture();
        let server = Server::new("native-https-issuer", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .oauth_http_routes(routes)
            .build();
        let running = Running::with_limits(
            &cx,
            server,
            policy(),
            SecuredHttpIoLimits::new(Duration::from_millis(500), Duration::from_secs(3)).unwrap(),
        )
        .await;
        assert_eq!(
            issuer_exchange(&cx, &running, registration_request())
                .await
                .status
                .0,
            201
        );
        let before = issuer.list_clients().len();
        let mut pipelined = encode(registration_request());
        pipelined.extend_from_slice(b"GET /oauth/authorize HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let incomplete = b"POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nOrigin: https://browser.example\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n{".to_vec();
        for (request, expected) in [(pipelined, 400), (incomplete, 408)] {
            let response =
                decode_wire(&exchange_bytes(&cx, running.address, request).await.unwrap());
            assert_eq!(response.status.0, expected);
            assert_eq!(response.headers["cache-control"], "no-store");
            assert_eq!(issuer.list_clients().len(), before);
            assert_eq!(approvals.load(Ordering::SeqCst), 0);
        }
        assert_eq!(
            issuer_exchange(&cx, &running, registration_request())
                .await
                .status
                .0,
            201
        );
        running.stop(&cx).await;
    });
}

fn readiness_server(probe: &Probe, capacity: usize) -> Server {
    Server::new("private-tls-readiness-server", "private-tls-version")
        .protocol_policy(ProtocolPolicy::ModernOnly)
        .unwrap()
        .http_config(
            HttpServerConfig::new()
                .health_path("/livez")
                .readiness_path("/readyz")
                .max_connections(capacity),
        )
        .auth_provider(probe.clone())
        .tool(probe.clone())
        .build()
}

async fn wait_operator(
    operator: &HttpOperatorHandle,
    predicate: impl Fn(&OperatorSnapshot) -> bool,
) -> OperatorSnapshot {
    let deadline = std::time::Instant::now() + EXCHANGE_TIMEOUT;
    loop {
        if let Ok(snapshot) = OperatorSnapshot::capture(operator)
            && predicate(&snapshot)
        {
            return snapshot;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "secured listener observation exceeded its test bound",
        );
        asupersync::runtime::yield_now().await;
    }
}

fn diagnostic(path: &str) -> HttpRequest {
    HttpRequest::new(HttpMethod::Get, path)
        .with_header("host", "localhost")
        .with_header("origin", ORIGIN)
        .with_header("authorization", "Bearer private-tls-health-bearer")
        .with_header("cookie", "private-tls-health-cookie")
        .with_header("x-request-id", "private-tls-health-request-id")
}

fn https_readiness(bytes: &[u8], status: u16) -> Value {
    let response = decode_wire(bytes);
    assert_eq!(response.status.0, status);
    assert_eq!(response.headers["cache-control"], "no-store");
    assert_eq!(response.headers["access-control-allow-origin"], ORIGIN);
    assert!(!response.headers.contains_key("www-authenticate"));
    assert!(response.body.len() < 2048);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["schema"], "fastmcp.http.readiness/v1");
    assert_eq!(body["snapshotSchema"], OperatorSnapshot::SCHEMA_VERSION);
    assert_eq!(body["schemaVersion"], OperatorSnapshot::SCHEMA_VERSION);
    assert_eq!(
        body.as_object().unwrap().len(),
        12 + usize::from(cfg!(feature = "tasks"))
    );
    if cfg!(feature = "tasks") {
        let tasks = &body["tasks"];
        assert_eq!(tasks["schema"], "fastmcp.tasks.store/v1");
        assert_eq!(
            tasks["schemaVersion"],
            fastmcp_core::OperatorTaskSnapshot::TASK_SCHEMA_VERSION
        );
        assert_eq!(tasks["scope"], "task_store");
        assert_eq!(tasks["status"], "observed");
        assert_eq!(tasks["storage"]["retainedTasks"], 0);
        assert_eq!(tasks["execution"]["reserved"], 0);
        assert_eq!(
            tasks["pressure"],
            json!({"storage": false, "execution": false, "retention": false})
        );
    } else {
        assert!(body.get("tasks").is_none());
    }
    assert!(body["reasons"].is_array());
    let wire = std::str::from_utf8(bytes).unwrap();
    for private in [
        "private-tls-readiness-server",
        "private-tls-version",
        "private-tls-health-bearer",
        "private-tls-health-cookie",
        "private-tls-health-request-id",
    ] {
        assert!(
            !wire.contains(private),
            "diagnostic exposed private context"
        );
    }
    body
}

async fn finish_admitted_tls<S>(cx: &Cx, stream: &mut S) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
        stream.write_all(&encode(request(false))).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let count = stream.read(&mut chunk).await.unwrap();
            if count == 0 {
                break;
            }
            assert!(response.len() + count <= 256 * 1024);
            response.extend_from_slice(&chunk[..count]);
        }
        response
    })
    .await
    .expect("a TLS request admitted before drain must complete")
}

#[test]
fn https_native_readiness_tracks_saturation_recovery_and_drain() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::configured(
            &cx,
            readiness_server(&probe, 1),
            policy(),
            Duration::from_secs(30),
        )
        .await;
        wait_operator(&running.operator, |snapshot| {
            snapshot.lifecycle() == OperatorLifecycle::Running
        })
        .await;
        let healthy = exchange(&cx, running.address, diagnostic("/readyz"))
            .await
            .unwrap();
        let body = https_readiness(&healthy, 200);
        assert_eq!(
            body["connections"],
            json!({"limit":1,"active":0,"reserved":0})
        );
        assert_eq!(body["saturated"], false);
        let generation = body["generation"].clone();
        assert_eq!(probe.counts(), (0, 0));

        // A fully established TLS socket owns the sole protocol permit. The
        // independent control connection must report saturation without
        // confiscating that permit or invoking authentication.
        let tcp = TcpStream::connect(running.address).await.unwrap();
        let occupied = connector(true, vec![b"http/1.1".to_vec()])
            .connect("localhost", tcp)
            .await
            .unwrap();
        wait_operator(&running.operator, |snapshot| {
            snapshot.connections().active == 1
        })
        .await;
        let saturated = exchange(&cx, running.address, diagnostic("/readyz"))
            .await
            .unwrap();
        let body = https_readiness(&saturated, 503);
        assert_eq!(body["readiness"], "ready");
        assert_eq!(body["saturated"], true);
        assert_eq!(body["connections"]["active"], 1);
        assert_eq!(body["generation"], generation);
        let live = decode_wire(
            &exchange(&cx, running.address, diagnostic("/livez"))
                .await
                .unwrap(),
        );
        assert_eq!(live.status.0, 200);
        assert_eq!(live.headers["cache-control"], "no-store");
        assert_eq!(
            serde_json::from_slice::<Value>(&live.body).unwrap(),
            json!({"status":"ok"})
        );
        drop(occupied);
        wait_operator(&running.operator, |snapshot| {
            snapshot.connections().in_use() == 0
        })
        .await;
        let recovered = exchange(&cx, running.address, diagnostic("/readyz"))
            .await
            .unwrap();
        assert_eq!(https_readiness(&recovered, 200)["generation"], generation);

        let tcp = TcpStream::connect(running.address).await.unwrap();
        let mut admitted = connector(true, vec![b"http/1.1".to_vec()])
            .connect("localhost", tcp)
            .await
            .unwrap();
        wait_operator(&running.operator, |snapshot| {
            snapshot.connections().active == 1
        })
        .await;
        running.operator.begin_drain().unwrap();
        let draining = exchange(&cx, running.address, diagnostic("/readyz"))
            .await
            .unwrap();
        assert_eq!(https_readiness(&draining, 503)["lifecycle"], "stopping");
        let refused = decode_wire(
            &exchange(&cx, running.address, request(false))
                .await
                .unwrap(),
        );
        assert_eq!(refused.status.0, 503);
        let metadata_path = policy().resource_metadata_path().unwrap().to_owned();
        let metadata = decode_wire(
            &exchange(&cx, running.address, diagnostic(&metadata_path))
                .await
                .unwrap(),
        );
        assert_eq!(
            metadata.status.0, 503,
            "the overflow lane must not turn another public route into a drain bypass",
        );
        assert_eq!(
            probe.counts(),
            (0, 0),
            "control capacity cannot dispatch MCP"
        );
        success(
            &decode_wire(&finish_admitted_tls(&cx, &mut admitted).await),
            false,
        );
        drop(admitted);
        assert_eq!(probe.counts(), (1, 1));
        let settled = wait_operator(&running.operator, |snapshot| {
            snapshot.connections().in_use() == 0
        })
        .await;
        assert_eq!(settled.counters().accepted, settled.counters().released);
        assert_eq!(settled.counters().probes_acquired, 0);
        let drained = exchange(&cx, running.address, diagnostic("/readyz"))
            .await
            .unwrap();
        let body = https_readiness(&drained, 503);
        assert_eq!(body["generation"], generation);
        assert_eq!(body["lifecycle"], "stopping");
        assert_eq!(body["saturated"], false, "drain must not reopen admission");
        let operator = running.operator.clone();
        running.stop(&cx).await;
        let stopped = OperatorSnapshot::capture(&operator).unwrap();
        assert_eq!(stopped.lifecycle(), OperatorLifecycle::Stopped);
        assert_eq!(stopped.connections().in_use(), 0);
        assert_eq!(stopped.counters().accepted, stopped.counters().released);
    });
}

#[test]
fn https_native_readiness_enforces_raw_security_without_authentication() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::configured(
            &cx,
            readiness_server(&probe, 1),
            policy(),
            Duration::from_secs(30),
        )
        .await;
        wait_operator(&running.operator, |snapshot| {
            snapshot.lifecycle() == OperatorLifecycle::Running
        })
        .await;
        for saturated in [false, true] {
            let occupied = if saturated {
                let tcp = TcpStream::connect(running.address).await.unwrap();
                let stream = connector(true, vec![b"http/1.1".to_vec()])
                    .connect("localhost", tcp)
                    .await
                    .unwrap();
                wait_operator(&running.operator, |snapshot| {
                    snapshot.connections().active == 1
                })
                .await;
                Some(stream)
            } else {
                None
            };
            let accepted = exchange(&cx, running.address, diagnostic("/readyz"))
                .await
                .unwrap();
            https_readiness(&accepted, if saturated { 503 } else { 200 });
            let mut missing_host = diagnostic("/readyz");
            missing_host.headers.remove("host");
            for (request, expected) in [
                (missing_host, 403),
                (
                    diagnostic("/readyz").with_header("host", "private-evil-host.example"),
                    403,
                ),
                (
                    diagnostic("/readyz")
                        .with_header("origin", "https://private-evil-origin.example"),
                    403,
                ),
                (diagnostic("/readyz?private-query-canary"), 400),
                (diagnostic("/readyz?"), 400),
                (
                    diagnostic("/readyz").with_body(b"private-body-canary".to_vec()),
                    400,
                ),
                (
                    HttpRequest::new(HttpMethod::Post, "/readyz")
                        .with_header("host", "localhost")
                        .with_header("origin", ORIGIN),
                    405,
                ),
            ] {
                let bytes = exchange(&cx, running.address, request).await.unwrap();
                let response = decode_wire(&bytes);
                assert_eq!(response.status.0, expected);
                assert_eq!(response.headers["cache-control"], "no-store");
                assert!(!std::str::from_utf8(&bytes).unwrap().contains("private-"));
                assert!(
                    response.body.is_empty(),
                    "refusal must not expose a snapshot"
                );
                assert_eq!(probe.counts(), (0, 0));
            }
            for extra in [
                "Host: localhost\r\n",
                "Origin: https://browser.example\r\n",
                "Content-Length: 0\r\n",
                "Transfer-Encoding: chunked\r\n",
            ] {
                let raw = format!(
                    "GET /readyz HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\nContent-Length: 0\r\n{extra}Connection: close\r\n\r\n",
                );
                let response = decode_wire(
                    &exchange_bytes(&cx, running.address, raw.into_bytes())
                        .await
                        .unwrap(),
                );
                assert_eq!(response.status.0, 400);
                assert!(response.body.is_empty());
                assert_eq!(probe.counts(), (0, 0));
            }
            for raw in [
                format!(
                    "GET /readyz HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
                ),
                format!(
                    "GET /readyz HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\nContent-Length: 0\r\nConnection: close\r\n\r\nGET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n",
                ),
            ] {
                let response = decode_wire(
                    &exchange_bytes(&cx, running.address, raw.into_bytes())
                        .await
                        .unwrap(),
                );
                assert_eq!(response.status.0, 400);
                assert!(response.body.is_empty());
                assert_eq!(probe.counts(), (0, 0));
            }
            let preflight = HttpRequest::new(HttpMethod::Options, "/readyz")
                .with_header("host", "localhost")
                .with_header("origin", ORIGIN)
                .with_header("access-control-request-method", "GET");
            let preflight = decode_wire(&exchange(&cx, running.address, preflight).await.unwrap());
            assert_eq!(preflight.status.0, 204);
            assert_eq!(preflight.headers["access-control-allow-origin"], ORIGIN);
            assert!(preflight.body.is_empty());
            assert_eq!(probe.counts(), (0, 0));
            let reaccepted = exchange(&cx, running.address, diagnostic("/readyz"))
                .await
                .unwrap();
            https_readiness(&reaccepted, if saturated { 503 } else { 200 });
            drop(occupied);
            wait_operator(&running.operator, |snapshot| {
                snapshot.connections().in_use() == 0
            })
            .await;
        }
        running.stop(&cx).await;
        assert_eq!(probe.counts(), (0, 0));
    });
}

#[test]
fn https_native_readiness_control_handshakes_are_bounded_and_recover_capacity() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::with_limits(
            &cx,
            readiness_server(&probe, 0),
            policy(),
            SecuredHttpIoLimits::new(Duration::from_secs(30), Duration::from_secs(30))
                .unwrap()
                .with_handshake_timeout(Duration::from_secs(120))
                .unwrap(),
        )
        .await;
        wait_operator(&running.operator, |snapshot| {
            snapshot.lifecycle() == OperatorLifecycle::Running
        })
        .await;
        let mut idle = TcpStream::connect(running.address).await.unwrap();
        wait_operator(&running.operator, |snapshot| {
            snapshot.counters().rejected >= 1
        })
        .await;
        let mut excess = TcpStream::connect(running.address).await.unwrap();
        let mut byte = [0_u8; 1];
        let refused =
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, excess.read(&mut byte)).await;
        assert!(
            matches!(refused, Ok(Ok(0) | Err(_))),
            "a second TLS control child must be hard-closed before handshake",
        );
        let expired =
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, idle.read(&mut byte)).await;
        assert!(
            matches!(expired, Ok(Ok(0) | Err(_))),
            "control handshake must expire below the normal 120-second allowance",
        );
        drop(excess);
        drop(idle);
        let recovered = exchange(&cx, running.address, diagnostic("/readyz"))
            .await
            .unwrap();
        let body = https_readiness(&recovered, 503);
        assert_eq!(
            body["connections"],
            json!({"limit":0,"active":0,"reserved":0})
        );
        assert_eq!(body["readiness"], "not_ready");
        let snapshot = OperatorSnapshot::capture(&running.operator).unwrap();
        assert_eq!(snapshot.counters().accepted, 0);
        assert_eq!(snapshot.counters().released, 0);
        assert_eq!(snapshot.counters().probes_acquired, 0);
        assert_eq!(probe.counts(), (0, 0));
        let operator = running.operator.clone();
        running.stop(&cx).await;
        assert_eq!(
            OperatorSnapshot::capture(&operator)
                .unwrap()
                .connections()
                .in_use(),
            0
        );
    });
}

const METRICS_TOKEN: &str = "test-only-native-tls-scrape-credential";

fn metrics_server(probe: &Probe, capacity: usize, config: HttpMetricsConfig) -> Server {
    Server::new("private-tls-metrics-server", "private-tls-metrics-version")
        .protocol_policy(ProtocolPolicy::ModernOnly)
        .unwrap()
        .http_config(
            HttpServerConfig::new()
                .health_path("/livez")
                .readiness_path("/readyz")
                .max_connections(capacity)
                .metrics(config),
        )
        .auth_provider(probe.clone())
        .tool(probe.clone())
        .build()
}

fn metrics_request(token: &str) -> HttpRequest {
    diagnostic("/metrics").with_header("authorization", format!("Bearer {token}"))
}

fn https_metrics(bytes: &[u8]) -> std::collections::BTreeMap<String, u64> {
    let response = decode_wire(bytes);
    assert_eq!(response.status.0, 200);
    assert_eq!(response.headers["cache-control"], "no-store");
    assert_eq!(response.headers["access-control-allow-origin"], ORIGIN);
    assert_eq!(
        response.headers["content-type"],
        fastmcp_core::OPERATOR_PROMETHEUS_CONTENT_TYPE,
    );
    assert!(!response.headers.contains_key("www-authenticate"));
    assert!(response.body.len() <= fastmcp_core::MAX_OPERATOR_PROMETHEUS_BYTES);
    let text = std::str::from_utf8(&response.body).unwrap();
    assert!(text.ends_with('\n'));
    let mut values = std::collections::BTreeMap::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let (name, value) = line.split_once(' ').expect("a metric has a numeric value");
        let name = name
            .strip_prefix("fastmcp_operator_http_")
            .unwrap()
            .strip_suffix("{profile=\"modern\"}")
            .expect("only the closed profile label may appear");
        assert!(
            values
                .insert(name.to_owned(), value.parse().unwrap())
                .is_none()
        );
    }
    assert_eq!(values.len(), 30);
    let wire = std::str::from_utf8(bytes).unwrap();
    for private in [
        METRICS_TOKEN,
        TOKEN,
        SUBJECT,
        TOOL,
        "private-tls-metrics-server",
        "private-tls-metrics-version",
        "private-tls-health-cookie",
        "private-tls-health-request-id",
    ] {
        assert!(
            !wire.contains(private),
            "metrics exposed private request or server context"
        );
    }
    values
}

#[test]
fn https_native_metrics_require_separate_credentials_and_preserve_raw_security() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::configured(
            &cx,
            metrics_server(
                &probe,
                1,
                HttpMetricsConfig::bearer("/metrics", METRICS_TOKEN).unwrap(),
            ),
            policy(),
            Duration::from_secs(30),
        )
        .await;
        wait_operator(&running.operator, |snapshot| {
            snapshot.lifecycle() == OperatorLifecycle::Running
        })
        .await;
        let values = https_metrics(
            &exchange(&cx, running.address, metrics_request(METRICS_TOKEN))
                .await
                .unwrap(),
        );
        assert_eq!(values["readiness_ready"], 1);
        assert_eq!(values["connections_active"], 0);
        assert_eq!(values["connections_reserved"], 0);
        assert_eq!(probe.counts(), (0, 0));

        let mut missing_token = metrics_request(METRICS_TOKEN);
        missing_token.headers.remove("authorization");
        for request in [
            missing_token,
            metrics_request(TOKEN),
            metrics_request("private-invalid-metrics-token"),
            metrics_request(METRICS_TOKEN)
                .with_header("authorization", format!("Basic {METRICS_TOKEN}")),
        ] {
            let response = decode_wire(&exchange(&cx, running.address, request).await.unwrap());
            assert_eq!(response.status.0, 401);
            assert_eq!(
                response.headers["www-authenticate"],
                "Bearer realm=\"fastmcp-metrics\""
            );
            assert_eq!(response.headers["cache-control"], "no-store");
            assert_eq!(response.headers["access-control-allow-origin"], ORIGIN);
            assert!(
                response.body.is_empty(),
                "failed scrape authentication reveals no snapshot"
            );
            assert_eq!(probe.counts(), (0, 0), "MCP auth cannot authorize a scrape");
        }

        for (request, status) in [
            (
                metrics_request(METRICS_TOKEN).with_header("host", "private-evil-host.example"),
                403,
            ),
            (
                metrics_request(METRICS_TOKEN)
                    .with_header("origin", "https://private-evil-origin.example"),
                403,
            ),
            (
                diagnostic("/metrics?private-query-canary")
                    .with_header("authorization", format!("Bearer {METRICS_TOKEN}")),
                400,
            ),
            (
                metrics_request(METRICS_TOKEN).with_body(b"private-body-canary".to_vec()),
                400,
            ),
            (
                HttpRequest::new(HttpMethod::Post, "/metrics")
                    .with_header("host", "localhost")
                    .with_header("authorization", format!("Bearer {METRICS_TOKEN}")),
                405,
            ),
        ] {
            let bytes = exchange(&cx, running.address, request).await.unwrap();
            let response = decode_wire(&bytes);
            assert_eq!(response.status.0, status);
            assert_eq!(response.headers["cache-control"], "no-store");
            assert!(response.body.is_empty());
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(!text.contains("private-"));
            assert!(!text.contains(METRICS_TOKEN));
            assert_eq!(probe.counts(), (0, 0));
        }

        for suffix in [
            format!("Authorization: Bearer {METRICS_TOKEN}\r\n\r\n"),
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_owned(),
            "\r\nGET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n".to_owned(),
        ] {
            let raw = format!(
                "GET /metrics HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\nauthorization: Bearer {METRICS_TOKEN}\r\nContent-Length: 0\r\nConnection: close\r\n{suffix}"
            );
            let response = decode_wire(
                &exchange_bytes(&cx, running.address, raw.into_bytes())
                    .await
                    .unwrap(),
            );
            assert_eq!(response.status.0, 400);
            assert!(response.body.is_empty());
            assert_eq!(probe.counts(), (0, 0));
        }

        // Credential separation is bidirectional: installing a scrape token
        // must not silently grant that token MCP authentication authority.
        let refused =
            request(false).with_header("authorization", format!("Bearer {METRICS_TOKEN}"));
        let response = decode_wire(&exchange(&cx, running.address, refused).await.unwrap());
        assert_eq!(response.status.0, 401);
        assert_eq!(probe.counts(), (1, 0));
        success(
            &decode_wire(
                &exchange(&cx, running.address, request(false))
                    .await
                    .unwrap(),
            ),
            false,
        );
        assert_eq!(probe.counts(), (2, 1));
        running.stop(&cx).await;
    });
}

#[test]
fn https_native_metrics_observe_reserved_capacity_and_drain_without_consuming_it() {
    run(|cx| async move {
        let probe = Probe::new();
        let running = Running::configured(
            &cx,
            metrics_server(
                &probe,
                1,
                HttpMetricsConfig::bearer("/metrics", METRICS_TOKEN).unwrap(),
            ),
            policy(),
            Duration::from_secs(30),
        )
        .await;
        wait_operator(&running.operator, |snapshot| {
            snapshot.lifecycle() == OperatorLifecycle::Running
        })
        .await;
        let permit = running
            .operator
            .admission_probe()
            .acquire(&cx, std::time::Instant::now() + Duration::from_secs(25))
            .unwrap();
        let before = OperatorSnapshot::capture(&running.operator).unwrap();
        assert_eq!(before.connections().reserved, 1);
        assert_eq!(before.connections().active, 0);
        let generation = before.configuration_generation();
        for _ in 0..2 {
            let values = https_metrics(
                &exchange(&cx, running.address, metrics_request(METRICS_TOKEN))
                    .await
                    .unwrap(),
            );
            assert_eq!(values["configuration_generation"], generation);
            assert_eq!(values["connections_reserved"], 1);
            assert_eq!(values["connections_active"], 0);
            assert_eq!(values["connections_saturated"], 1);
            assert_eq!(
                values["readiness_ready"], 1,
                "saturation is distinct from structural readiness"
            );
            let after = OperatorSnapshot::capture(&running.operator).unwrap();
            assert_eq!(after.connections(), before.connections());
            assert_eq!(after.counters().accepted, before.counters().accepted);
            assert_eq!(after.counters().released, before.counters().released);
            assert_eq!(
                after.counters().probes_acquired,
                before.counters().probes_acquired
            );
        }
        let denied = decode_wire(
            &exchange(&cx, running.address, metrics_request(TOKEN))
                .await
                .unwrap(),
        );
        assert_eq!(denied.status.0, 401);
        assert!(denied.body.is_empty());
        assert_eq!(
            OperatorSnapshot::capture(&running.operator)
                .unwrap()
                .connections(),
            before.connections()
        );
        assert_eq!(probe.counts(), (0, 0));

        drop(permit);
        let recovered = https_metrics(
            &exchange(&cx, running.address, metrics_request(METRICS_TOKEN))
                .await
                .unwrap(),
        );
        assert_eq!(recovered["connections_reserved"], 0);
        assert_eq!(recovered["connections_saturated"], 0);
        assert_eq!(recovered["configuration_generation"], generation);
        running.operator.begin_drain().unwrap();
        let draining = https_metrics(
            &exchange(&cx, running.address, metrics_request(METRICS_TOKEN))
                .await
                .unwrap(),
        );
        assert_eq!(draining["lifecycle_stopping"], 1);
        assert_eq!(draining["readiness_stopping"], 1);
        assert_eq!(draining["readiness_ready"], 0);
        let refused = decode_wire(
            &exchange(&cx, running.address, request(false))
                .await
                .unwrap(),
        );
        assert_eq!(
            refused.status.0, 503,
            "the diagnostics lane cannot admit MCP after drain"
        );
        assert_eq!(probe.counts(), (0, 0));
        let operator = running.operator.clone();
        running.stop(&cx).await;
        let stopped = OperatorSnapshot::capture(&operator).unwrap();
        assert_eq!(stopped.lifecycle(), OperatorLifecycle::Stopped);
        assert_eq!(stopped.connections().in_use(), 0);
        assert_eq!(
            stopped.counters().accepted + stopped.counters().probes_acquired,
            stopped.counters().released
        );
    });
}

#[test]
fn https_native_metrics_are_opt_in_and_route_collisions_fail_before_binding() {
    run(|cx| async move {
        let probe = Probe::new();
        let metadata_path = policy().resource_metadata_path().unwrap().to_owned();
        for path in ["/mcp", "/livez", "/readyz", metadata_path.as_str()] {
            let server = metrics_server(&probe, 1, HttpMetricsConfig::public(path));
            let error = match Box::pin(server.bind_secured_https(
                &cx,
                "not-a-socket-address",
                policy(),
                acceptor(),
            ))
            .await
            {
                Ok(_) => panic!("overlapping diagnostics must fail before socket binding"),
                Err(error) => error,
            };
            assert!(
                error.message.contains("route"),
                "route admission must fail before address resolution: {error}"
            );
        }
        assert_eq!(probe.counts(), (0, 0));

        let running = Running::configured(
            &cx,
            readiness_server(&probe, 1),
            policy(),
            Duration::from_secs(30),
        )
        .await;
        let response = decode_wire(
            &exchange(&cx, running.address, metrics_request(METRICS_TOKEN))
                .await
                .unwrap(),
        );
        assert_eq!(
            response.status.0, 404,
            "ordinary listeners do not expose metrics implicitly"
        );
        assert!(response.body.is_empty());
        assert_eq!(probe.counts(), (0, 0));
        running.stop(&cx).await;
    });
}

#[derive(Default)]
struct LifespanGate {
    entered: AtomicUsize,
    released: std::sync::atomic::AtomicBool,
    changed: asupersync::sync::Notify,
}

impl LifespanGate {
    async fn enter(&self) {
        self.entered.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
        self.changed
            .wait_until(|| self.released.load(Ordering::SeqCst))
            .await;
    }

    async fn started(&self, cx: &Cx) {
        asupersync::time::timeout(
            cx.now(),
            EXCHANGE_TIMEOUT,
            self.changed
                .wait_until(|| self.entered.load(Ordering::SeqCst) > 0),
        )
        .await
        .expect("native HTTPS must drive the configured async lifecycle hook");
    }

    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.changed.notify_waiters();
    }
}

#[test]
fn native_https_async_lifespan_waits_for_noncooperative_handler() {
    use std::sync::atomic::AtomicBool;

    struct HeldTool {
        probe: Probe,
        entered: Arc<AtomicBool>,
        released: Arc<AtomicBool>,
        finished: Arc<AtomicBool>,
    }

    impl ToolHandler for HeldTool {
        fn definition(&self) -> Tool {
            self.probe.definition()
        }

        fn call(&self, cx: &McpContext, arguments: Value) -> McpResult<Vec<Content>> {
            self.entered.store(true, Ordering::Release);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !self.released.load(Ordering::Acquire) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "test handler release timed out"
                );
                // Deliberately ignore cancellation; this is synchronous work
                // retained in the caller's blocking pool, not an async spin.
                std::thread::sleep(Duration::from_millis(1));
            }
            let result = self.probe.call(cx, arguments);
            self.finished.store(true, Ordering::Release);
            result
        }
    }

    struct ReleaseOnDrop(Arc<AtomicBool>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    run(|cx| async move {
        asupersync::time::timeout(cx.now(), Duration::from_secs(15), async {
            let probe = Probe::new();
            let entered = Arc::new(AtomicBool::new(false));
            let released = Arc::new(AtomicBool::new(false));
            let finished = Arc::new(AtomicBool::new(false));
            let _release_on_failure = ReleaseOnDrop(Arc::clone(&released));
            let cleanup_calls = Arc::new(AtomicUsize::new(0));
            let observed_calls = Arc::clone(&cleanup_calls);
            let observed_finish = Arc::clone(&finished);
            let server = Server::new("native-https-retained-handler", "1")
                .protocol_policy(ProtocolPolicy::ModernOnly)
                .unwrap()
                .auth_provider(probe.clone())
                .tool(HeldTool {
                    probe: probe.clone(),
                    entered: Arc::clone(&entered),
                    released: Arc::clone(&released),
                    finished: Arc::clone(&finished),
                })
                .on_shutdown_async(move |_| async move {
                    assert!(
                        observed_finish.load(Ordering::Acquire),
                        "application cleanup must not run over a live handler"
                    );
                    observed_calls.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                })
                .build();
            let mut running =
                Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
            let address = running.address;
            let mut peer = cx
                .spawn(move |owned| async move { exchange(&owned, address, request(false)).await })
                .unwrap();
            while !entered.load(Ordering::Acquire) {
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
            assert_eq!(probe.counts(), (1, 0));
            running
                .owner
                .cancel_with(CancelKind::User, Some("retained HTTPS handler test"));
            let outcome = asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(4),
                running.task.as_mut().unwrap().join(&cx),
            )
            .await
            .expect("noncooperative work must not make listener shutdown unbounded")
            .unwrap()
            .unwrap();
            running.task = None;
            let HttpServerShutdown::Nonquiescent(mut retained) = outcome else {
                panic!("a live blocking handler must remain caller-owned shutdown debt")
            };
            assert_eq!(cleanup_calls.load(Ordering::Acquire), 0);
            assert!(!finished.load(Ordering::Acquire));
            assert!(matches!(
                retained.settle_for(Duration::from_millis(10)).await,
                fastmcp_server::HttpShutdownSettlement::Pending { .. }
            ));
            assert_eq!(cleanup_calls.load(Ordering::Acquire), 0);
            released.store(true, Ordering::Release);
            retained.settle(&cx).await.unwrap();
            assert!(finished.load(Ordering::Acquire));
            assert_eq!(cleanup_calls.load(Ordering::Acquire), 1);
            assert_eq!(probe.counts(), (1, 1));
            // Cancellation may close the socket without a terminal response;
            // the peer's result cannot stand in for actual handler settlement.
            let _peer_result = peer.join(&cx).await.unwrap();
            assert!(cx.checkpoint().is_ok());
        })
        .await
        .expect("retained HTTPS work and cleanup must settle within the test bound");
    });
}

#[test]
fn https_native_async_lifespan_gates_dispatch_and_retains_cleanup() {
    run(|cx| async move {
        let probe = Probe::new();
        let startup = Arc::new(LifespanGate::default());
        let shutdown = Arc::new(LifespanGate::default());
        let start = Arc::clone(&startup);
        let stop = Arc::clone(&shutdown);
        let server = Server::new("native-https-lifespan", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .on_startup_async(move |_| async move {
                start.enter().await;
                Ok(())
            })
            .on_shutdown_async(move |_| async move {
                stop.enter().await;
                Ok(())
            })
            .build();
        let mut running = Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
        startup.started(&cx).await;
        let address = running.address;
        let mut request_task = cx
            .spawn(move |peer| async move { exchange(&peer, address, request(false)).await })
            .unwrap();
        asupersync::runtime::yield_now().await;
        assert!(!request_task.is_finished());
        assert_eq!(probe.counts(), (0, 0));
        let snapshot = OperatorSnapshot::capture(&running.operator).unwrap();
        assert_eq!(snapshot.lifecycle(), OperatorLifecycle::Starting);
        assert_eq!(snapshot.connections().in_use(), 0);

        startup.release();
        let response = request_task.join(&cx).await.unwrap().unwrap();
        success(&decode_wire(&response), false);
        assert_eq!(probe.counts(), (1, 1));
        running
            .owner
            .cancel_with(CancelKind::User, Some("async HTTPS lifespan test complete"));
        shutdown.started(&cx).await;
        let outcome = asupersync::time::timeout(
            cx.now(),
            EXCHANGE_TIMEOUT,
            running.task.as_mut().unwrap().join(&cx),
        )
        .await
        .expect("listener must return retained cleanup within its observation bound")
        .unwrap()
        .unwrap();
        running.task = None;
        let HttpServerShutdown::Nonquiescent(mut retained) = outcome else {
            panic!("pending async cleanup must remain caller-owned");
        };
        assert_eq!(shutdown.entered.load(Ordering::SeqCst), 1);
        assert!(matches!(
            retained.poll_settlement(),
            fastmcp_server::HttpShutdownSettlement::Pending { remaining: 1 }
        ));
        assert!(matches!(
            retained.settle_for(Duration::from_millis(5)).await,
            fastmcp_server::HttpShutdownSettlement::Pending { remaining: 1 }
        ));
        assert_eq!(shutdown.entered.load(Ordering::SeqCst), 1);
        shutdown.release();
        asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, retained.settle(&cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(startup.entered.load(Ordering::SeqCst), 1);
        assert_eq!(shutdown.entered.load(Ordering::SeqCst), 1);
        assert!(cx.checkpoint().is_ok());
    });
}

#[test]
fn https_native_failed_async_startup_cleans_up_without_opening_admission() {
    run(|cx| async move {
        let probe = Probe::new();
        let cleanup = Arc::new(LifespanGate::default());
        let stop = Arc::clone(&cleanup);
        let server = Server::new("native-https-failed-startup", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .on_startup_async(|_| async {
                Err(fastmcp_core::McpError::internal_error(
                    "planted HTTPS startup failure",
                ))
            })
            .on_shutdown_async(move |_| async move {
                stop.enter().await;
                Ok(())
            })
            .build();
        let mut running = Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
        cleanup.started(&cx).await;
        let address = running.address;
        let mut request_task = cx
            .spawn(move |peer| async move { exchange(&peer, address, request(false)).await })
            .unwrap();
        asupersync::runtime::yield_now().await;
        assert!(!running.task.as_ref().unwrap().is_finished());
        assert_eq!(probe.counts(), (0, 0));
        let snapshot = OperatorSnapshot::capture(&running.operator).unwrap();
        assert_eq!(snapshot.lifecycle(), OperatorLifecycle::Starting);
        assert_eq!(snapshot.connections().in_use(), 0);

        cleanup.release();
        let result = asupersync::time::timeout(
            cx.now(),
            EXCHANGE_TIMEOUT,
            running.task.as_mut().unwrap().join(&cx),
        )
        .await
        .unwrap()
        .unwrap();
        running.task = None;
        let error = result.err().expect("failed startup must fail the listener");
        assert!(error.message.contains("planted HTTPS startup failure"));
        assert!(request_task.join(&cx).await.unwrap().is_err());
        assert_eq!(cleanup.entered.load(Ordering::SeqCst), 1);
        assert_eq!(probe.counts(), (0, 0));
        assert!(cx.checkpoint().is_ok());
    });
}

#[test]
fn https_native_async_cleanup_failure_cannot_report_quiescent_success() {
    run(|cx| async move {
        let probe = Probe::new();
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&cleanup_calls);
        let server = Server::new("native-https-failed-cleanup", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .on_shutdown_async(move |_| async move {
                observed.fetch_add(1, Ordering::SeqCst);
                Err(fastmcp_core::McpError::internal_error(
                    "planted HTTPS cleanup failure",
                ))
            })
            .build();
        let mut running = Running::configured(&cx, server, policy(), Duration::from_secs(10)).await;
        let response = exchange(&cx, running.address, request(false))
            .await
            .unwrap();
        success(&decode_wire(&response), false);
        running.owner.cancel_with(
            CancelKind::User,
            Some("failing HTTPS cleanup test complete"),
        );
        let result = asupersync::time::timeout(
            cx.now(),
            EXCHANGE_TIMEOUT,
            running.task.as_mut().unwrap().join(&cx),
        )
        .await
        .unwrap()
        .unwrap();
        running.task = None;
        let error = match result {
            Err(error) => error,
            Ok(HttpServerShutdown::Nonquiescent(retained)) => {
                asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, retained.settle(&cx))
                    .await
                    .unwrap()
                    .expect_err("retained cleanup failure must reach the caller")
            }
            Ok(HttpServerShutdown::Quiescent) => {
                panic!("failed cleanup is not successful shutdown")
            }
        };
        assert!(error.message.contains("planted HTTPS cleanup failure"));
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
        assert_eq!(probe.counts(), (1, 1));
        assert!(cx.checkpoint().is_ok());
    });
}

#[cfg(all(feature = "proxy", feature = "websocket"))]
mod authenticated_websocket {
    use super::*;
    use asupersync::net::TcpListener;
    use fastmcp_client::{ClientBuilder, ClientProtocolPlan};
    use fastmcp_server::WebSocketServerShutdown;
    use fastmcp_transport::websocket::{AsyncWsClientTransport, WebSocketBearerToken};

    struct NativeServer {
        address: SocketAddr,
        owner: Cx,
        task: Option<TaskHandle<McpResult<WebSocketServerShutdown>>>,
    }

    impl NativeServer {
        async fn start(cx: &Cx, probe: &Probe) -> Self {
            let listener = Server::new("authenticated-native-wss", "1")
                .protocol_policy(ProtocolPolicy::ModernOnly)
                .unwrap()
                .auth_provider(probe.clone())
                .tool(probe.clone())
                .build()
                .bind_websocket(cx, "127.0.0.1:0")
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (ready, mut readiness) = asupersync::channel::oneshot::channel();
            let task = cx
                .spawn(move |server_cx| async move {
                    let _ = ready.send_blocking(server_cx.clone());
                    Box::pin(listener.serve(&server_cx)).await
                })
                .unwrap();
            Self {
                address,
                owner: readiness.recv(cx).await.unwrap(),
                task: Some(task),
            }
        }

        async fn stop(mut self, cx: &Cx) {
            self.owner
                .cancel_with(CancelKind::User, Some("native WSS test complete"));
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, async {
                let shutdown = self.task.as_mut().unwrap().join(cx).await.unwrap().unwrap();
                self.task = None;
                if let WebSocketServerShutdown::Nonquiescent(shutdown) = shutdown {
                    shutdown.settle(cx).await.unwrap();
                }
            })
            .await
            .expect("native WebSocket children settle within the test bound");
            assert!(cx.checkpoint().is_ok());
        }
    }

    impl Drop for NativeServer {
        fn drop(&mut self) {
            self.owner
                .cancel_with(CancelKind::User, Some("native WSS server owner dropped"));
        }
    }

    // The shipped WebSocket listener accepts TCP. This test front only
    // terminates verified TLS and forwards unchanged bytes to that listener;
    // the real server owns Upgrade authentication and every MCP response.
    struct TlsFront {
        address: SocketAddr,
        owner: Cx,
        task: Option<TaskHandle<Vec<Vec<u8>>>>,
    }

    impl TlsFront {
        async fn start(cx: &Cx, upstream: SocketAddr, connections: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let identity = acceptor();
            let (ready, mut readiness) = asupersync::channel::oneshot::channel();
            let task = cx
                .spawn(move |front_cx| async move {
                    let _ = ready.send_blocking(front_cx.clone());
                    let mut observed = Vec::with_capacity(connections);
                    for _ in 0..connections {
                        let head =
                            asupersync::time::timeout(front_cx.now(), EXCHANGE_TIMEOUT, async {
                                let (tcp, _) = listener.accept().await.unwrap();
                                let mut tls = identity.accept(tcp).await.unwrap();
                                assert_eq!(tls.alpn_protocol(), Some(b"http/1.1".as_slice()),);
                                let head = subscription_wire_prefix(&mut tls, b"\r\n\r\n").await;
                                let mut plain = TcpStream::connect(upstream).await.unwrap();
                                plain.write_all(&head).await.unwrap();
                                plain.flush().await.unwrap();
                                // Either peer may close without a TLS close-notify
                                // after a rejected Upgrade or WebSocket close.
                                let _ = Box::pin(asupersync::io::copy_bidirectional(
                                    &mut tls, &mut plain,
                                ))
                                .await;
                                head
                            })
                            .await
                            .expect("TLS Upgrade and native MCP exchange remain bounded");
                        observed.push(head);
                    }
                    observed
                })
                .unwrap();
            Self {
                address,
                owner: readiness.recv(cx).await.unwrap(),
                task: Some(task),
            }
        }

        async fn finish(mut self, cx: &Cx) -> Vec<Vec<u8>> {
            let observed = asupersync::time::timeout(
                cx.now(),
                EXCHANGE_TIMEOUT,
                self.task.as_mut().unwrap().join(cx),
            )
            .await
            .expect("the TLS front releases every accepted connection")
            .unwrap();
            self.task = None;
            assert!(cx.checkpoint().is_ok());
            observed
        }
    }

    impl Drop for TlsFront {
        fn drop(&mut self) {
            self.owner
                .cancel_with(CancelKind::User, Some("native WSS TLS front owner dropped"));
        }
    }

    fn authorization_values(head: &[u8]) -> Vec<&str> {
        std::str::from_utf8(head)
            .unwrap()
            .split("\r\n")
            .skip(1)
            .filter_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                    .map(|(_, value)| value.trim())
            })
            .collect()
    }

    #[test]
    fn native_wss_bearer_authenticates_mcp_and_rejects_same_peer_mismatch() {
        run(|cx| async move {
            let probe = Probe::new();
            let server = NativeServer::start(&cx, &probe).await;
            let front = TlsFront::start(&cx, server.address, 3).await;
            let url = format!("wss://{}/mcp?fixture=authenticated-wss", front.address);
            let trust = connector(true, vec![b"http/1.1".to_vec()]);

            // The same TLS endpoint refuses both absent and altered credentials
            // before a client can negotiate MCP or invoke application work.
            let missing =
                AsyncWsClientTransport::connect_wss_with_connector(&cx, &url, &trust).await;
            assert!(missing.is_err());
            assert_eq!(probe.counts(), (0, 0));

            let wrong_token = WebSocketBearerToken::new(format!("{TOKEN}-altered")).unwrap();
            let wrong = AsyncWsClientTransport::connect_wss_with_connector_and_bearer(
                &cx,
                &url,
                &trust,
                &wrong_token,
            )
            .await;
            let error = match wrong {
                Err(error) => error,
                Ok(_) => panic!("an altered bearer must not acquire a WebSocket transport"),
            };
            assert!(!error.to_string().contains(TOKEN));
            assert!(!format!("{error:?}").contains(TOKEN));
            assert_eq!(probe.counts(), (1, 0));

            let token = WebSocketBearerToken::new(TOKEN.to_owned()).unwrap();
            assert!(!format!("{token:?}").contains(TOKEN));
            let transport = AsyncWsClientTransport::connect_wss_with_connector_and_bearer(
                &cx, &url, &trust, &token,
            )
            .await
            .unwrap();
            let mut client = ClientBuilder::new()
                .client_info("authenticated-native-wss-consumer", "1")
                .protocol_plan(ClientProtocolPlan::websocket(ProtocolPolicy::ModernOnly))
                .connect_websocket_with_cx(&cx, transport)
                .await
                .unwrap();
            let arguments = json!({"echo": "WSS: 世界 + %2F"});
            let result = client
                .call_tool(&cx, TOOL, arguments.clone())
                .await
                .unwrap();
            let result: Value = serde_json::from_str(&result.encode().unwrap()).unwrap();
            let payload: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(payload, json!({"subject": SUBJECT, "arguments": arguments}));
            assert_eq!(
                probe.counts(),
                (2, 1),
                "one accepted Upgrade retains its principal through MCP negotiation and dispatch",
            );
            client.close(&cx).await.unwrap();
            drop(client);

            let observed = front.finish(&cx).await;
            assert_eq!(observed.len(), 3, "no refused Upgrade is retried");
            for head in &observed {
                assert!(head.starts_with(b"GET /mcp?fixture=authenticated-wss HTTP/1.1\r\n"));
            }
            assert!(authorization_values(&observed[0]).is_empty());
            assert_eq!(
                authorization_values(&observed[1]),
                vec![format!("Bearer {TOKEN}-altered")],
            );
            assert_eq!(
                authorization_values(&observed[2]),
                vec![format!("Bearer {TOKEN}")],
            );
            server.stop(&cx).await;
            assert!(cx.checkpoint().is_ok());
        });
    }

    #[test]
    fn native_wss_bearer_keeps_default_certificate_verification() {
        run(|cx| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let identity = acceptor();
            let mut peer = cx
                .spawn(move |peer_cx| async move {
                    asupersync::time::timeout(peer_cx.now(), EXCHANGE_TIMEOUT, async {
                        let (tcp, _) = listener.accept().await.unwrap();
                        assert!(
                            identity.accept(tcp).await.is_err(),
                            "the default client must reject this private test CA",
                        );
                    })
                    .await
                    .expect("the rejected TLS handshake releases its peer");
                })
                .unwrap();
            let token = WebSocketBearerToken::new(TOKEN.to_owned()).unwrap();
            let connected = asupersync::time::timeout(
                cx.now(),
                EXCHANGE_TIMEOUT,
                AsyncWsClientTransport::connect_wss_with_bearer(
                    &cx,
                    &format!("wss://{address}/mcp"),
                    &token,
                ),
            )
            .await
            .expect("default trust rejection settles within the caller's test bound");
            let error = match connected {
                Err(error) => error,
                Ok(_) => panic!("bearer authentication cannot bypass TLS verification"),
            };
            assert!(!error.to_string().contains(TOKEN));
            assert!(!format!("{error:?}").contains(TOKEN));
            peer.join(&cx).await.unwrap();
            assert!(cx.checkpoint().is_ok());
        });
    }
}
