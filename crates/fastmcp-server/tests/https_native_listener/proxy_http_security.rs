//! Configured proxy upstreams over real verified TLS and native secured dispatch.
//! The parent supplies only its test certificate and caller-owned runtime. Both
//! gateway and upstream use the shipped HTTP admission/authentication paths.

use super::*;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

use asupersync::channel::oneshot;
use asupersync::net::TcpListener;
use fastmcp_client::http_auth::BoundBearerCredential;
use fastmcp_client::{ClientProtocolPlan, StdioSubscriptionEvent};
use fastmcp_core::{CanonicalHttpUrl, McpRequestCancellation};
use fastmcp_protocol::{ClientCapabilities, ClientInfo, ServerNotification, SubscriptionFilter};
use fastmcp_server::{
    FinalSubscriptionPublisher, ProxyClient, ProxyHttpUpstreamConfig, ProxyUpstreamBindingRegistry,
    ServerHttpEndpoint,
};

const ROTATED_TOKEN: &str = "test-only-rotated-proxy-upstream-token";
const DOWNSTREAM_TOKEN: &str = "test-only-downstream-proxy-token";

struct Observed {
    headers: BTreeMap<String, String>,
    body: Value,
}

enum ReplyMode {
    Complete,
    HoldBody(oneshot::Sender<()>),
    Subscription(usize),
}

struct Upstream {
    listener: TcpListener,
    endpoint: ServerHttpEndpoint,
    policy: HttpSecurityPolicy,
    publisher: FinalSubscriptionPublisher,
    probe: Probe,
    seen: Mutex<Vec<Observed>>,
}

impl Upstream {
    async fn new() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let probe = Probe {
            verifier: StaticTokenVerifier::new([
                (TOKEN, AuthContext::with_subject(SUBJECT)),
                (
                    ROTATED_TOKEN,
                    AuthContext::with_subject("rotated-upstream-principal"),
                ),
            ])
            .unwrap(),
            authentications: Arc::new(AtomicUsize::new(0)),
            effects: Arc::new(AtomicUsize::new(0)),
        };
        let server = Server::new("configured-proxy-upstream", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .auth_provider(probe.clone())
            .tool(probe.clone())
            .build();
        let publisher = server.subscription_publisher();
        #[cfg(feature = "legacy-2024-11-05")]
        let endpoint = server
            .into_http_endpoint(format!("http://{}", listener.local_addr().unwrap()))
            .unwrap();
        #[cfg(not(feature = "legacy-2024-11-05"))]
        let endpoint = server.into_http_endpoint().unwrap();
        Arc::new(Self {
            listener,
            endpoint,
            publisher,
            probe,
            seen: Mutex::new(Vec::new()),
            policy: HttpSecurityPolicy::new(
                HttpEndpointConfig::new("/mcp", HttpAdmissionLimits::new(32, 8192, 65536).unwrap())
                    .unwrap(),
                &origin,
                vec![],
            )
            .unwrap(),
        })
    }

    fn resource(&self) -> CanonicalHttpUrl {
        CanonicalHttpUrl::parse(&format!(
            "https://{}/mcp",
            self.listener.local_addr().unwrap()
        ))
        .unwrap()
    }

    fn base_config(&self) -> ProxyHttpUpstreamConfig {
        ProxyHttpUpstreamConfig::new(
            ClientProtocolPlan::http(
                ProtocolPolicy::ModernOnly,
                Some(self.resource()),
                None,
                None,
                "trusted-proxy-route".to_owned(),
                "trusted-proxy-security".to_owned(),
                "native-https".to_owned(),
                1,
                1,
                1,
            )
            .unwrap(),
            ClientInfo {
                name: "configured-gateway".to_owned(),
                version: "1".to_owned(),
            },
            ClientCapabilities::default(),
        )
    }

    fn configuration(&self, credential: BoundBearerCredential) -> ProxyHttpUpstreamConfig {
        self.base_config()
            .bearer_credential(credential)
            .resource_root_certificate(
                self.resource(),
                Certificate::from_pem(ROOT).unwrap().remove(0),
            )
            .unwrap()
    }

    fn quiet(&self) {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            self.listener.poll_accept(&mut context).is_pending(),
            "refusal or cache reuse must not open another upstream connection"
        );
    }

    fn complete<'a, T: 'a>(
        self: &'a Arc<Self>,
        cx: &'a Cx,
        requests: usize,
        operation: impl Future<Output = T> + 'a,
    ) -> impl Future<Output = T> + 'a {
        let operation = Box::pin(operation);
        async move {
            let peer = self.clone();
            let mut task = cx
                .spawn(move |peer_cx| async move {
                    for _ in 0..requests {
                        peer.reply(&peer_cx, ReplyMode::Complete).await;
                    }
                })
                .unwrap();
            let result = asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, operation)
                .await
                .expect("configured proxy exchange remains bounded");
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, task.join(cx))
                .await
                .unwrap()
                .unwrap();
            result
        }
    }

    async fn reply(&self, cx: &Cx, mode: ReplyMode) {
        let (socket, _) = self.listener.accept().await.unwrap();
        let mut socket = acceptor().accept(socket).await.unwrap();
        let head = subscription_wire_prefix(&mut socket, b"\r\n\r\n").await;
        let head = std::str::from_utf8(&head).unwrap();
        assert_eq!(head.lines().next().unwrap(), "POST /mcp HTTP/1.1");
        let mut headers = BTreeMap::new();
        for line in head.lines().skip(1).filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            assert!(
                headers
                    .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                    .is_none()
            );
        }
        assert!(!headers.contains_key("transfer-encoding"));
        let length: usize = headers["content-length"].parse().unwrap();
        assert!(length <= 65536);
        let mut bytes = vec![0; length];
        socket.read_exact(&mut bytes).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let mut request = HttpRequest::new(HttpMethod::Post, "/mcp").with_body(bytes);
        for (name, value) in &headers {
            request = request.with_header(name, value);
        }
        let reply = Box::pin(
            self.endpoint
                .handle_secured_async(cx, &self.policy, request),
        )
        .await
        .unwrap();
        self.seen.lock().unwrap().push(Observed { headers, body });
        let (response, stream) = reply.into_parts();
        let mut head = format!("HTTP/1.1 {} Response\r\n", response.status.0);
        for (name, value) in &response.headers {
            if !name.eq_ignore_ascii_case("content-length")
                && !name.eq_ignore_ascii_case("connection")
                && !name.eq_ignore_ascii_case("transfer-encoding")
            {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        if let Some(mut stream) = stream {
            let ReplyMode::Subscription(events) = mode else {
                panic!("only the explicit subscription case expects an SSE body");
            };
            head.push_str("transfer-encoding: chunked\r\nconnection: close\r\n\r\n");
            socket.write_all(head.as_bytes()).await.unwrap();
            for _ in 0..events {
                let event = stream
                    .next_event(cx)
                    .await
                    .unwrap()
                    .unwrap()
                    .to_bytes()
                    .unwrap();
                socket
                    .write_all(format!("{:x}\r\n", event.len()).as_bytes())
                    .await
                    .unwrap();
                socket.write_all(&event).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
                socket.flush().await.unwrap();
            }
            let mut byte = [0; 1];
            let closed =
                asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, socket.read(&mut byte))
                    .await
                    .expect("revoked or expired subscription must release its TLS socket");
            assert!(!matches!(closed, Ok(count) if count > 0));
            stream.close(cx).await;
        } else {
            head.push_str(&format!(
                "content-length: {}\r\nconnection: close\r\n\r\n",
                response.body.len(),
            ));
            socket.write_all(head.as_bytes()).await.unwrap();
            if let ReplyMode::HoldBody(ready) = mode {
                socket.flush().await.unwrap();
                let _ = ready.send_blocking(());
                let mut byte = [0; 1];
                let closed =
                    asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, socket.read(&mut byte))
                        .await
                        .expect("revoked response must release its TLS socket");
                assert!(!matches!(closed, Ok(count) if count > 0));
            } else {
                assert!(matches!(mode, ReplyMode::Complete));
                socket.write_all(&response.body).await.unwrap();
                socket.flush().await.unwrap();
                let _ = socket.shutdown().await;
            }
        }
    }
}

fn refused<T>(result: McpResult<T>) {
    let Err(error) = result else {
        panic!("configured security refusal must fail closed")
    };
    for private in [TOKEN, ROTATED_TOKEN, DOWNSTREAM_TOKEN] {
        assert!(!error.to_string().contains(private));
        assert!(!format!("{error:?}").contains(private));
    }
}

async fn connect(
    peer: &Arc<Upstream>,
    cx: &Cx,
    registry: &mut ProxyUpstreamBindingRegistry,
    configuration: &ProxyHttpUpstreamConfig,
) -> ProxyClient {
    peer.complete(
        cx,
        1,
        registry.connect_http_with_config(cx, "route", "native-https", 7, configuration),
    )
    .await
    .unwrap()
}

#[test]
fn configured_https_proxy_mounts_real_gateway_without_forwarding_downstream_credentials() {
    run(|cx| async move {
        let peer = Upstream::new().await;
        let credential = BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap();
        let config = peer.configuration(credential);
        assert!(!format!("{config:?}").contains(TOKEN));
        assert!(!format!("{config:?}").contains("BEGIN CERTIFICATE"));
        let mut registry = ProxyUpstreamBindingRegistry::default();
        let proxy = connect(&peer, &cx, &mut registry, &config).await;
        let cloned = config.clone();
        let cached = registry
            .connect_http_with_config(&cx, "route", "native-https", 7, &cloned)
            .await
            .unwrap();
        peer.quiet();
        assert_eq!(cached.upstream_binding(), proxy.upstream_binding());
        assert_eq!(peer.seen.lock().unwrap().len(), 1);
        let catalog = peer
            .complete(&cx, 1, proxy.catalog_typed_with_cx(&cx))
            .await
            .unwrap();
        let gateway = Server::new("configured-public-gateway", "1")
            .protocol_policy(ProtocolPolicy::ModernOnly)
            .unwrap()
            .auth_provider(TokenAuthProvider::new(
                StaticTokenVerifier::new([(
                    DOWNSTREAM_TOKEN,
                    AuthContext::with_subject("downstream-principal"),
                )])
                .unwrap(),
            ))
            .as_proxy_typed("secure", proxy, catalog)
            .unwrap()
            .build();
        #[cfg(feature = "legacy-2024-11-05")]
        let gateway = gateway
            .into_http_endpoint("http://gateway.example")
            .unwrap();
        #[cfg(not(feature = "legacy-2024-11-05"))]
        let gateway = gateway.into_http_endpoint().unwrap();
        let policy = HttpSecurityPolicy::new(
            HttpEndpointConfig::new("/mcp", HttpAdmissionLimits::new(32, 8192, 65536).unwrap())
                .unwrap(),
            "https://gateway.example",
            vec![],
        )
        .unwrap();
        let request = HttpRequest::new(HttpMethod::Post, "/mcp")
            .with_header("host", "gateway.example")
            .with_header("authorization", format!("Bearer {DOWNSTREAM_TOKEN}"))
            .with_header("content-type", "application/json")
            .with_header("accept", "application/json")
            .with_header("mcp-protocol-version", FINAL_PROTOCOL_VERSION)
            .with_header("mcp-method", "tools/call")
            .with_header("mcp-name", format!("secure/{TOOL}"))
            .with_body(
                serde_json::to_vec(&json!({
                    "jsonrpc":"2.0", "id":71, "method":"tools/call",
                    "params":{"name":format!("secure/{TOOL}"), "arguments":{"echo":"TLS: 世界"},
                        "_meta":{"io.modelcontextprotocol/protocolVersion":FINAL_PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities":{}}},
                }))
                .unwrap(),
            );
        let reply = peer
            .complete(
                &cx,
                1,
                Box::pin(gateway.handle_secured_async(&cx, &policy, request)),
            )
            .await
            .unwrap();
        assert_eq!(reply.response().status.0, 200);
        assert!(!reply.is_streaming());
        let result: Value = serde_json::from_slice(&reply.response().body).unwrap();
        let payload: Value =
            serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["subject"], SUBJECT);
        assert_eq!(payload["arguments"]["echo"], "TLS: 世界");
        let observed = peer.seen.lock().unwrap();
        assert_eq!(observed.len(), 3);
        for request in observed.iter() {
            assert_eq!(request.headers["authorization"], format!("Bearer {TOKEN}"));
            assert!(
                !request
                    .headers
                    .values()
                    .any(|value| value.contains(DOWNSTREAM_TOKEN))
            );
            assert!(!request.body.to_string().contains(DOWNSTREAM_TOKEN));
        }
        assert_eq!(observed.last().unwrap().body["params"]["name"], TOOL);
        assert_eq!(observed.last().unwrap().headers["mcp-name"], TOOL);
        assert_eq!(peer.probe.counts(), (3, 1));
    });
}

#[test]
fn configured_https_proxy_partitions_rotated_credentials_and_survives_old_revocation() {
    run(|cx| async move {
        let peer = Upstream::new().await;
        let first = BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap();
        let config = peer.configuration(first.clone());
        let mut registry = ProxyUpstreamBindingRegistry::default();
        let old = connect(&peer, &cx, &mut registry, &config).await;
        let rotated = config.clone().bearer_credential(
            BoundBearerCredential::bind(peer.resource(), ROTATED_TOKEN).unwrap(),
        );
        let current = connect(&peer, &cx, &mut registry, &rotated).await;
        assert_eq!(
            peer.seen.lock().unwrap()[1].headers["authorization"],
            format!("Bearer {ROTATED_TOKEN}")
        );
        first.revoke();
        let context = McpContext::new(cx.clone(), 4);
        refused(old.call_tool_typed_async(&context, TOOL, json!({})).await);
        peer.quiet();
        peer.complete(
            &cx,
            1,
            current.call_tool_typed_async(&context, TOOL, json!({})),
        )
        .await
        .unwrap();
        assert_eq!(peer.probe.counts(), (3, 1));
        assert_eq!(
            peer.seen.lock().unwrap()[2].headers["authorization"],
            format!("Bearer {ROTATED_TOKEN}")
        );
    });
}

#[test]
fn configured_https_proxy_rejects_wrong_resource_expired_revoked_and_invalid_trust_before_contact()
{
    run(|cx| async move {
        let peer = Upstream::new().await;
        let wrong =
            CanonicalHttpUrl::parse(&format!("{}-other", peer.resource().as_str())).unwrap();
        let revoked = BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap();
        revoked.revoke();
        let configurations = [
            peer.configuration(BoundBearerCredential::bind(wrong.clone(), TOKEN).unwrap()),
            peer.configuration(
                BoundBearerCredential::bind_with_expiry(
                    peer.resource(),
                    TOKEN,
                    Instant::now() - Duration::from_secs(1),
                )
                .unwrap(),
            ),
            peer.configuration(revoked),
            peer.base_config()
                .bearer_credential(BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap())
                .resource_root_certificate(wrong, Certificate::from_pem(ROOT).unwrap().remove(0))
                .unwrap(),
        ];
        let mut registry = ProxyUpstreamBindingRegistry::default();
        for config in configurations {
            refused(
                registry
                    .connect_http_with_config(&cx, "route", "native-https", 7, &config)
                    .await,
            );
            peer.quiet();
        }
        assert!(
            peer.configuration(BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap())
                .resource_root_certificate(
                    peer.resource(),
                    Certificate::from_pem(ROOT).unwrap().remove(0),
                )
                .is_err(),
            "duplicate roots must be rejected by native bounded trust admission"
        );
        peer.quiet();
        assert_eq!(peer.probe.counts(), (0, 0));
    });
}

#[cfg(feature = "native-tls-roots")]
#[test]
fn configured_https_proxy_does_not_reuse_private_trust_for_a_different_configuration() {
    run(|cx| async move {
        let peer = Upstream::new().await;
        let credential = BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap();
        let private = peer.configuration(credential.clone());
        let mut registry = ProxyUpstreamBindingRegistry::default();
        let _ = connect(&peer, &cx, &mut registry, &private).await;
        let public_roots_only = peer.base_config().bearer_credential(credential);
        let socket_peer = peer.clone();
        let mut task = cx
            .spawn(move |_| async move {
                let (tcp, _) = socket_peer.listener.accept().await.unwrap();
                assert!(
                    acceptor().accept(tcp).await.is_err(),
                    "the private test CA must not be admitted by ordinary root trust"
                );
            })
            .unwrap();
        refused(
            asupersync::time::timeout(
                cx.now(),
                EXCHANGE_TIMEOUT,
                registry.connect_http_with_config(
                    &cx,
                    "route",
                    "native-https",
                    7,
                    &public_roots_only,
                ),
            )
            .await
            .unwrap(),
        );
        asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, task.join(&cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.probe.counts(), (1, 0));
        peer.quiet();
    });
}

#[test]
fn configured_https_proxy_revocation_discards_an_in_flight_call_response() {
    run(|cx| async move {
        let peer = Upstream::new().await;
        let credential = BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap();
        let config = peer.configuration(credential.clone());
        let mut registry = ProxyUpstreamBindingRegistry::default();
        let proxy = connect(&peer, &cx, &mut registry, &config).await;
        let (ready, mut started) = oneshot::channel();
        let socket_peer = peer.clone();
        let mut server = cx
            .spawn(move |peer_cx| async move {
                socket_peer
                    .reply(&peer_cx, ReplyMode::HoldBody(ready))
                    .await;
            })
            .unwrap();
        let request_proxy = proxy.clone();
        let mut request = cx
            .spawn(move |request_cx| async move {
                request_proxy
                    .call_tool_typed_async(&McpContext::new(request_cx, 81), TOOL, json!({}))
                    .await
            })
            .unwrap();
        asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, started.recv(&cx))
            .await
            .unwrap()
            .unwrap();
        credential.revoke();
        refused(
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, request.join(&cx))
                .await
                .unwrap()
                .unwrap(),
        );
        asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, server.join(&cx))
            .await
            .unwrap()
            .unwrap();
        refused(
            proxy
                .call_tool_typed_async(&McpContext::new(cx.clone(), 82), TOOL, json!({}))
                .await,
        );
        peer.quiet();
        assert_eq!(
            peer.probe.counts(),
            (2, 1),
            "the dispatched effect is never retried after revocation"
        );
    });
}

#[test]
fn configured_https_proxy_subscription_preserves_trust_and_observes_revocation_or_expiry() {
    run(|cx| async move {
        for expire in [false, true] {
            let peer = Upstream::new().await;
            let deadline = Instant::now() + Duration::from_secs(2);
            let credential = if expire {
                BoundBearerCredential::bind_with_expiry(peer.resource(), TOKEN, deadline).unwrap()
            } else {
                BoundBearerCredential::bind(peer.resource(), TOKEN).unwrap()
            };
            let config = peer.configuration(credential.clone());
            let mut registry = ProxyUpstreamBindingRegistry::default();
            let proxy = connect(&peer, &cx, &mut registry, &config).await;
            let socket_peer = peer.clone();
            let mut server = cx
                .spawn(move |peer_cx| async move {
                    socket_peer
                        .reply(&peer_cx, ReplyMode::Subscription(2))
                        .await;
                })
                .unwrap();
            let filter = SubscriptionFilter {
                tools_list_changed: Some(true),
                ..Default::default()
            };
            assert!(
                asupersync::time::timeout(
                    cx.now(),
                    EXCHANGE_TIMEOUT,
                    proxy.start_catalog_listener(&cx, filter),
                )
                .await
                .unwrap()
                .unwrap()
            );
            let cancellation = McpRequestCancellation::new();
            assert!(matches!(
                asupersync::time::timeout(
                    cx.now(),
                    EXCHANGE_TIMEOUT,
                    proxy.next_catalog_listener_event(&cx, &cancellation),
                )
                .await
                .unwrap()
                .unwrap(),
                StdioSubscriptionEvent::Acknowledged(_)
            ));
            assert_eq!(
                peer.publisher
                    .publish(ServerNotification::ToolsListChanged(None))
                    .unwrap(),
                1
            );
            assert!(matches!(
                asupersync::time::timeout(
                    cx.now(),
                    EXCHANGE_TIMEOUT,
                    proxy.next_catalog_listener_event(&cx, &cancellation),
                )
                .await
                .unwrap()
                .unwrap(),
                StdioSubscriptionEvent::Notification(ServerNotification::ToolsListChanged(_))
            ));
            let waiting_proxy = proxy.clone();
            let mut waiting = cx
                .spawn(move |read_cx| async move {
                    waiting_proxy
                        .next_catalog_listener_event(&read_cx, &cancellation)
                        .await
                })
                .unwrap();
            asupersync::runtime::yield_now().await;
            if !expire {
                credential.revoke();
            }
            refused(
                asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, waiting.join(&cx))
                    .await
                    .unwrap()
                    .unwrap(),
            );
            if expire {
                assert!(
                    Instant::now() >= deadline,
                    "expiry must not revoke a still-live credential"
                );
            }
            asupersync::time::timeout(cx.now(), EXCHANGE_TIMEOUT, server.join(&cx))
                .await
                .unwrap()
                .unwrap();
            refused(
                proxy
                    .call_tool_typed_async(&McpContext::new(cx.clone(), 91), TOOL, json!({}))
                    .await,
            );
            peer.quiet();
            assert_eq!(peer.probe.counts(), (2, 0));
        }
    });
}
