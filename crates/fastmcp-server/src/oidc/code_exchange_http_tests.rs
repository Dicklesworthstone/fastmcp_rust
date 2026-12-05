use super::*;
use fastmcp_protocol::jose::{AdmittedRsaJwks, ExternalRs256SigningDeadline, verify_compact_jws_rs256};

const CLIENT: &str = "live-openid-client";
const REDIRECT: &str = "https://client.example.test/callback";
const RESOURCE: &str = "https://fastmcp.invalid/mcp";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const AUTHENTICATED_AT: i64 = 1_700_000_000;

struct LoginEvidence;

impl oauth::AuthorizationApprovalBackend for LoginEvidence {
    fn generation(&self) -> oauth::AuthorizationApprovalGeneration {
        oauth::AuthorizationApprovalGeneration::from_bytes([93; 32])
    }

    fn approve(&self, request: &oauth::AuthorizationApprovalRequest) -> oauth::AuthorizationApprovalDisposition {
        oauth::AuthorizationApprovalDisposition::Approved(
            request.approve(
                "login-owner".to_string(), request.scopes().to_vec(),
                request.resource().map(str::to_owned), self.generation(),
            ).unwrap().with_authentication_time(AUTHENTICATED_AT).unwrap(),
        )
    }
}

fn oauth_fixture() -> Arc<oauth::OAuthServer> {
    let oauth = Arc::new(oauth::OAuthServer::with_approval_backend(
        oauth::OAuthServerConfig::default(), Arc::new(LoginEvidence),
    ));
    oauth.register_client(
        oauth::OAuthClient::builder(CLIENT).redirect_uri(REDIRECT)
            .scopes(["openid", "mcp", "profile"]).build().unwrap(),
    ).unwrap();
    oauth
}

fn authorize_query(scope: &str, extra: &str) -> String {
    format!(
        "response_type=code&client_id={CLIENT}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&resource=https%3A%2F%2Ffastmcp.invalid%2Fmcp&scope={scope}&state=original-state&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256{extra}",
    )
}

fn get_request(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: loopback\r\nConnection: close\r\n\r\n").into_bytes()
}

fn token_post(form: &str) -> Vec<u8> {
    format!(
        "POST /oauth/token HTTP/1.1\r\nHost: loopback\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len(),
    ).into_bytes()
}

fn code_from_redirect(response: &[u8]) -> Result<String, String> {
    if !response.starts_with(b"HTTP/1.1 303") {
        return Err("OpenID authorization did not return a redirect".to_owned());
    }
    let location = live_http_response_header(response, "location")?;
    let location = url::Url::parse(&location).map_err(|_| "invalid redirect URL".to_owned())?;
    if location.query_pairs().find(|(name, _)| name == "state").map(|(_, value)| value.into_owned())
        != Some("original-state".to_owned())
        || location.query_pairs().find(|(name, _)| name == "iss").map(|(_, value)| value.into_owned())
            != Some("https://fastmcp.invalid/".to_owned())
    {
        return Err("authorization did not preserve state and issuer".to_owned());
    }
    location.query_pairs().find_map(|(name, value)| (name == "code").then(|| value.into_owned()))
        .ok_or_else(|| "authorization omitted its code".to_owned())
}

fn code_form(code: &str, verifier: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", CLIENT).append_pair("code", code)
        .append_pair("redirect_uri", REDIRECT).append_pair("resource", RESOURCE)
        .append_pair("code_verifier", verifier).finish()
}

fn json_body(response: &[u8]) -> Result<serde_json::Value, String> {
    serde_json::from_slice(live_http_response_body(response)?)
        .map_err(|_| "OAuth response was not JSON".to_owned())
}

fn authorization_request(query: &str) -> asupersync::http::h1::Request {
    asupersync::http::h1::Request {
        method: Http1Method::Get,
        uri: format!("/oauth/authorize?{query}"),
        version: asupersync::http::h1::Version::Http11,
        headers: Vec::new(),
        body: Vec::new(),
        trailers: Vec::new(),
        peer_addr: None,
    }
}

#[test]
fn native_oidc_rejects_duplicate_empty_nonce_and_unsupported_authentication_controls() {
    let oauth = oauth_fixture();
    let provider = native_pending_oidc_provider(&oauth, "https://fastmcp.invalid/oidc/jwks");
    let routes = OAuthHttpRoutes::new(Arc::clone(&oauth), "https://fastmcp.invalid/oauth")
        .unwrap().with_oidc(provider).unwrap();
    for extra in [
        "&nonce=", "&nonce=one&nonce=two", "&nonce=one&%6eonce=two",
        "&nonce=one&max_age=0", "&nonce=one&prompt=login", "&nonce=one&request_uri=https%3A%2F%2Fclient.example%2Frequest",
        "&nonce=one&response_mode=form_post",
    ] {
        let query = authorize_query("openid", extra);
        let request = authorization_request(&query);
        let response = dispatch_oauth_h1_request(&routes, &request, "/oauth/authorize", &query);
        assert!(matches!(response.status.0, 303 | 400));
        assert!(oauth.state.read().unwrap().authorization_codes.is_empty());
    }
    let query = authorize_query("openid", "&nonce=one&response_mode=query");
    let request = authorization_request(&query);
    let response = dispatch_oauth_h1_request(&routes, &request, "/oauth/authorize", &query);
    assert_eq!(response.status.0, 303);
    assert_eq!(oauth.state.read().unwrap().authorization_codes.len(), 1);
}

#[test]
fn live_http_oidc_code_pkce_nonce_signed_id_token_userinfo_and_refresh() {
    run_live_http_test(|cx| async move {
        let oauth = oauth_fixture();
        let signer = oidc::signer_activation_tests::native_dynamic_test_signer();
        let canonical = signer.canonical_public_jwks().map_err(|_| "invalid fixture JWKS".to_owned())?;
        let provider = Arc::new(oidc::OidcProvider::with_defaults(Arc::clone(&oauth))
            .map_err(|_| "provider construction failed".to_owned())?);
        let verifier = Arc::new(LiveLoopbackOidcReadBackVerifier {
            address: Mutex::new(None), generation: signer.binding().ring_generation(),
        });
        let store = Arc::new(LiveOidcActivationStore::default());
        provider.set_id_token_signing_activation_dependencies(
            verifier.clone(), store.clone(),
        ).map_err(|_| "activation dependencies failed".to_owned())?;
        provider.begin_id_token_signing_activation(signer, "https://fastmcp.invalid/oidc/jwks")
            .map_err(|_| "signer admission failed".to_owned())?;
        provider.publish_id_token_signing_jwks(canonical)
            .map_err(|_| "JWKS publication failed".to_owned())?;
        let routes = OAuthHttpRoutes::new(Arc::clone(&oauth), "https://fastmcp.invalid/oauth")
            .map_err(|_| "OAuth routes failed".to_owned())?.with_oidc(Arc::clone(&provider))
            .map_err(|_| "OIDC routes failed".to_owned())?;
        let bound = Server::new("live-oidc-code", "1.0.0").oauth_http_routes(routes).build()
            .bind_http(&cx, "127.0.0.1:0").await.map_err(|_| "listener bind failed".to_owned())?;
        let address = bound.local_addr().map_err(|_| "listener address failed".to_owned())?;
        verifier.set_address(address);
        let caller_cx = cx.clone();
        let mut client = cx.spawn(move |client_cx| async move {
            let result = async {
                provider.activate_id_token_signing(&client_cx,
                    ExternalRs256SigningDeadline::new(Duration::from_secs(1)).unwrap(),
                ).await.map_err(|_| "live JWKS read-back activation failed".to_owned())?;
                let authorize = live_http_exchange(address, get_request(&format!(
                    "/oauth/authorize?{}", authorize_query("openid", "&nonce=original-nonce&response_mode=query"),
                ))).await?;
                let code = code_from_redirect(&authorize)?;
                // This negative differs only in its verifier; it cannot consume
                // the code that the immediately following request redeems.
                let wrong = live_http_exchange(address, token_post(&code_form(&code, &"x".repeat(43)))).await?;
                if !wrong.starts_with(b"HTTP/1.1 400") || json_body(&wrong)?["error"] != "invalid_grant" {
                    return Err(format!(
                        "wrong PKCE verifier did not fail closed: {}",
                        String::from_utf8_lossy(&wrong)
                    ));
                }
                let form = format!("{}&nonce=untrusted-token-request-nonce", code_form(&code, VERIFIER));
                let token = live_http_exchange(address, token_post(&form)).await?;
                if !token.starts_with(b"HTTP/1.1 200")
                    || live_http_response_header(&token, "cache-control")? != "no-store"
                    || live_http_response_header(&token, "pragma")? != "no-cache"
                {
                    return Err("OpenID code exchange did not return a no-store success".to_owned());
                }
                let token = json_body(&token)?;
                let id_token = token["id_token"].as_str().ok_or_else(|| "missing signed ID token".to_owned())?;
                let public = live_http_exchange(address, get_request("/oidc/jwks")).await?;
                let keys = AdmittedRsaJwks::from_json(live_http_response_body(&public)?)
                    .map_err(|_| "public JWKS was not admitted".to_owned())?;
                let verified = verify_compact_jws_rs256(id_token, &keys)
                    .map_err(|_| "ID token failed public signature verification".to_owned())?;
                let claims = verified.claims();
                for (name, expected) in [
                    ("iss", serde_json::json!("https://fastmcp.invalid/")),
                    ("sub", serde_json::json!("login-owner")),
                    ("aud", serde_json::json!(CLIENT)),
                    ("nonce", serde_json::json!("original-nonce")),
                    ("auth_time", serde_json::json!(AUTHENTICATED_AT)),
                ] {
                    if claims.get(name) != Some(&expected) {
                        return Err(format!("ID token lost its {name} authorization binding"));
                    }
                }
                let access = token["access_token"].as_str().ok_or_else(|| "missing access token".to_owned())?;
                let metadata = oauth.validate_access_token(access).ok_or_else(|| "access token was not committed".to_owned())?;
                if metadata.resource.as_deref() != Some(RESOURCE) {
                    return Err("access-token resource binding changed".to_owned());
                }
                let userinfo = live_http_exchange(address, format!(
                    "GET /oauth/userinfo HTTP/1.1\r\nHost: loopback\r\nAuthorization: Bearer {access}\r\nConnection: close\r\n\r\n",
                ).into_bytes()).await?;
                if !userinfo.starts_with(b"HTTP/1.1 200") || json_body(&userinfo)?["sub"] != "login-owner" {
                    return Err("the committed OpenID token could not access UserInfo".to_owned());
                }
                let replay = live_http_exchange(address, token_post(&form)).await?;
                if !replay.starts_with(b"HTTP/1.1 400") || json_body(&replay)?["error"] != "invalid_grant" {
                    return Err("a consumed authorization code was replayed".to_owned());
                }
                let refresh = token["refresh_token"].as_str().ok_or_else(|| "missing refresh token".to_owned())?;
                let refresh_form = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("grant_type", "refresh_token").append_pair("client_id", CLIENT)
                    .append_pair("refresh_token", refresh).append_pair("resource", RESOURCE).finish();
                let refreshed = live_http_exchange(address, token_post(&refresh_form)).await?;
                let refreshed_json = json_body(&refreshed)?;
                if !refreshed.starts_with(b"HTTP/1.1 200") || refreshed_json.get("id_token").is_some()
                    || refreshed_json["refresh_token"].as_str().is_none_or(|next| next == refresh)
                {
                    return Err("refresh did not rotate without inventing another ID token".to_owned());
                }
                let plain = live_http_exchange(address, get_request(&format!(
                    "/oauth/authorize?{}", authorize_query("mcp", ""),
                ))).await?;
                let plain = live_http_exchange(address, token_post(&code_form(&code_from_redirect(&plain)?, VERIFIER))).await?;
                if !plain.starts_with(b"HTTP/1.1 200") || json_body(&plain)?.get("id_token").is_some() {
                    return Err("ordinary OAuth unexpectedly emitted an ID token".to_owned());
                }
                Ok(())
            }.await;
            caller_cx.cancel_with(CancelKind::User, Some("live OIDC code flow finished"));
            result
        }).map_err(|_| "client spawn failed".to_owned())?;
        let serve = bound.serve(&cx).await;
        client.join(&cx).await.map_err(|_| "client join failed".to_owned())??;
        require_quiescent_http_shutdown(
            serve.map_err(|_| "server shutdown failed".to_owned())?, "live OIDC code flow",
        ).await
    });
}

#[derive(Default)]
struct CallbackGate {
    entered: AtomicBool,
    open: Mutex<bool>,
    released: Condvar,
}

impl CallbackGate {
    fn wait(&self) {
        self.entered.store(true, Ordering::Release);
        let open = self.open.lock().unwrap();
        let (open, _) = self.released.wait_timeout_while(
            open, Duration::from_secs(15), |open| !*open,
        ).unwrap();
        let released = *open;
        drop(open);
        assert!(released, "independent metadata request must release the callback gate");
    }

    fn release(&self) {
        *self.open.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.released.notify_all();
    }
}

struct CallbackControl {
    reactor_thread: std::thread::ThreadId,
    enabled: AtomicBool,
    gates: [Arc<CallbackGate>; 4],
    calls: [AtomicUsize; 4],
    deadline: Mutex<Option<asupersync::Time>>,
    cas_returned: AtomicBool,
}

impl CallbackControl {
    fn new() -> Self {
        Self {
            reactor_thread: std::thread::current().id(),
            enabled: AtomicBool::new(false),
            gates: std::array::from_fn(|_| Arc::new(CallbackGate::default())),
            calls: std::array::from_fn(|_| AtomicUsize::new(0)),
            deadline: Mutex::new(None),
            cas_returned: AtomicBool::new(false),
        }
    }

    fn observe(&self, phase: usize, cx: &Cx) -> usize {
        if !self.enabled.load(Ordering::Acquire) {
            return 0;
        }
        assert_ne!(std::thread::current().id(), self.reactor_thread,
            "synchronous claims/store callbacks must run on an admitted worker");
        let deadline = cx.budget().deadline.expect("native callback receives a finite Cx deadline");
        {
            let mut original = self.deadline.lock().unwrap();
            if let Some(original) = *original {
                assert_eq!(deadline, original, "preparation and finalization share one deadline");
            } else {
                *original = Some(deadline);
            }
        }
        let call = self.calls[phase].fetch_add(1, Ordering::AcqRel) + 1;
        self.gates[phase].wait();
        call
    }
}

/// Every early return, assertion or cancelled client releases each worker.
struct ReleaseCallbacks(Arc<CallbackControl>);

impl Drop for ReleaseCallbacks {
    fn drop(&mut self) {
        for gate in &self.0.gates {
            gate.release();
        }
    }
}

struct CallbackActivationStore {
    inner: LiveOidcActivationStore,
    control: Arc<CallbackControl>,
}

impl oidc::OidcSigningActivationStore for CallbackActivationStore {
    fn load(&self, cx: &Cx, issuer: &str) -> Result<Option<oidc::OidcSigningActivationStoreRecord>, oidc::OidcError> {
        self.control.observe(1, cx);
        oidc::OidcSigningActivationStore::load(&self.inner, cx, issuer)
    }

    fn compare_and_set(
        &self,
        cx: &Cx,
        expected: Option<u64>,
        next: oidc::OidcSigningActivationStoreRecord,
    ) -> Result<oidc::OidcSigningActivationStoreRecord, oidc::OidcError> {
        // Preparation reasserts the same generation; finalization advances it.
        // Gate both callbacks independently so the finalization cancellation
        // case cannot accidentally exercise only the pre-signing fence.
        let phase = if expected == Some(next.activation_generation()) { 2 } else { 3 };
        self.control.observe(phase, cx);
        // Deliberately complete even if cancellation arrived while blocked:
        // only the framework's post-callback fence can prevent token commit.
        let result = oidc::OidcSigningActivationStore::compare_and_set(&self.inner, cx, expected, next);
        if phase == 3 && self.control.enabled.load(Ordering::Acquire) {
            self.control.cas_returned.store(true, Ordering::Release);
        }
        result
    }
}

async fn wait_for_callback(
    cx: &Cx,
    control: &CallbackControl,
    phase: usize,
) -> Result<(), String> {
    // Unoptimized debug Argon2id dummy verification on the 2-worker KdfExecutor
    // takes ~3.5s per token exchange before phase 0 enters claims_fn.
    asupersync::time::timeout(cx.now(), Duration::from_secs(15), async {
        while !control.gates[phase].entered.load(Ordering::Acquire) {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
    })
    .await
    .map_err(|_| {
        let counts: Vec<usize> = control
            .calls
            .iter()
            .map(|c| c.load(Ordering::Acquire))
            .collect();
        format!("native OIDC callback phase {phase} never reached its gate (calls={counts:?})")
    })
}

fn exercise_callback_lanes(cancel_at: Option<usize>) {
    run_live_http_test(move |cx| async move {
        let oauth = oauth_fixture();
        let control = Arc::new(CallbackControl::new());
        let _release_on_exit = ReleaseCallbacks(Arc::clone(&control));
        let store = Arc::new(CallbackActivationStore {
            inner: LiveOidcActivationStore::default(), control: Arc::clone(&control),
        });
        let signer = oidc::signer_activation_tests::native_dynamic_test_signer();
        let canonical = signer.canonical_public_jwks().map_err(|_| "fixture JWKS failed".to_owned())?;
        let provider = Arc::new(oidc::OidcProvider::with_defaults(Arc::clone(&oauth))
            .map_err(|_| "fixture provider failed".to_owned())?);
        let claims_control = Arc::clone(&control);
        provider.set_claims_fn(move |subject| {
            let callback_cx = Cx::current().expect("claims callback inherits its admitted worker context");
            let call = claims_control.observe(0, &callback_cx);
            Some(oidc::UserClaims::new(subject).with_name(format!("claims-snapshot-{call}")))
        });
        let verifier = Arc::new(LiveLoopbackOidcReadBackVerifier {
            address: Mutex::new(None), generation: signer.binding().ring_generation(),
        });
        provider.set_id_token_signing_activation_dependencies(verifier.clone(), store.clone())
            .map_err(|_| "fixture dependencies failed".to_owned())?;
        provider.begin_id_token_signing_activation(signer, "https://fastmcp.invalid/oidc/jwks")
            .map_err(|_| "fixture signer admission failed".to_owned())?;
        provider.publish_id_token_signing_jwks(canonical)
            .map_err(|_| "fixture publication failed".to_owned())?;
        let routes = OAuthHttpRoutes::new(Arc::clone(&oauth), "https://fastmcp.invalid/oauth")
            .map_err(|_| "fixture OAuth routes failed".to_owned())?.with_oidc(provider.clone())
            .map_err(|_| "fixture OIDC routes failed".to_owned())?;
        let metadata_path = routes.metadata_path().to_owned();
        let bound = Server::new("oidc-callback-lanes", "1.0.0").oauth_http_routes(routes).build()
            .bind_http(&cx, "127.0.0.1:0").await.map_err(|_| "fixture listener failed".to_owned())?;
        let address = bound.local_addr().map_err(|_| "fixture listener address failed".to_owned())?;
        verifier.set_address(address);
        let caller_cx = cx.clone();
        let client_control = Arc::clone(&control);
        let mut client = cx.spawn(move |client_cx| async move {
            let _release_on_client_exit = ReleaseCallbacks(Arc::clone(&client_control));
            let result = async {
                provider.activate_id_token_signing(&client_cx,
                    ExternalRs256SigningDeadline::new(Duration::from_secs(1)).unwrap(),
                ).await.map_err(|_| "fixture signer activation failed".to_owned())?;
                let authorize = live_http_exchange(address, get_request(&format!(
                    "/oauth/authorize?{}", authorize_query("openid%20profile", "&nonce=callback-nonce"),
                ))).await?;
                let code = code_from_redirect(&authorize)?;
                client_control.enabled.store(true, Ordering::Release);
                let request = token_post(&code_form(&code, VERIFIER));
                let mut exchange = client_cx.spawn(move |_exchange_cx| async move {
                    live_http_exchange(address, request).await
                }).map_err(|_| "token exchange spawn failed".to_owned())?;
                for phase in 0..4 {
                    if let Err(err) = wait_for_callback(&client_cx, &client_control, phase).await {
                        let exchange_state = match asupersync::time::timeout(
                            client_cx.now(),
                            Duration::from_millis(200),
                            exchange.join(&client_cx),
                        )
                        .await
                        {
                            Ok(Ok(Ok(bytes))) => {
                                format!("finished HTTP: {}", String::from_utf8_lossy(&bytes))
                            }
                            Ok(Ok(Err(http_err))) => format!("finished Err({http_err})"),
                            Ok(Err(join_err)) => format!("join Err({join_err:?})"),
                            Err(_) => "still pending".to_owned(),
                        };
                        return Err(format!("{err}; exchange={exchange_state}"));
                    }
                    // The blocked callback can finish only after this separate
                    // socket request completes on the same current-thread reactor.
                    let metadata = live_http_exchange(address, get_request(&metadata_path)).await?;
                    if !metadata.starts_with(b"HTTP/1.1 200") {
                        return Err("blocked OIDC callback prevented metadata service".to_owned());
                    }
                    if cancel_at == Some(phase) {
                        caller_cx.cancel_with(CancelKind::User, Some("cancel blocked OIDC callback"));
                        client_control.gates[phase].release();
                        let _ = exchange.join(&client_cx).await;
                        return Ok(());
                    }
                    client_control.gates[phase].release();
                }
                let response = exchange.join(&client_cx).await
                    .map_err(|_| "token exchange join failed".to_owned())??;
                if !response.starts_with(b"HTTP/1.1 200") {
                    return Err("callback-lane exchange did not succeed".to_owned());
                }
                let response = json_body(&response)?;
                let keys = AdmittedRsaJwks::from_json(&provider.activated_jwks_document()
                    .map_err(|_| "active public keys disappeared".to_owned())?)
                    .map_err(|_| "active public keys were invalid".to_owned())?;
                let verified = verify_compact_jws_rs256(response["id_token"].as_str()
                    .ok_or_else(|| "callback-lane exchange omitted ID token".to_owned())?, &keys)
                    .map_err(|_| "callback-lane ID token failed signature verification".to_owned())?;
                if verified.claims().get("name") != Some(&serde_json::json!("claims-snapshot-1")) {
                    return Err("ID token did not use the one completed claims snapshot".to_owned());
                }
                for calls in &client_control.calls {
                    if calls.load(Ordering::Acquire) != 1 {
                        return Err("a native claims/store phase repeated its callback".to_owned());
                    }
                }
                Ok(())
            }.await;
            caller_cx.cancel_with(CancelKind::User, Some("OIDC callback-lane test finished"));
            result
        }).map_err(|_| "callback-lane client spawn failed".to_owned())?;
        let serve = bound.serve(&cx).await;
        client.join(&cx).await.map_err(|_| "callback-lane client join failed".to_owned())??;
        require_quiescent_http_shutdown(
            serve.map_err(|_| "callback-lane server shutdown failed".to_owned())?, "OIDC callbacks",
        ).await?;
        if let Some(phase) = cancel_at {
            let state = oauth.state.read().unwrap();
            if state.authorization_codes.len() != 1 || !state.access_tokens.is_empty()
                || !state.refresh_tokens.is_empty()
            {
                return Err("a callback completing after cancellation committed tokens".to_owned());
            }
            if phase == 3 && !control.cas_returned.load(Ordering::Acquire) {
                return Err("cancelled finalization was not drained through callback retirement".to_owned());
            }
        }
        Ok(())
    });
}

#[test]
fn live_http_oidc_claims_and_activation_callbacks_leave_metadata_serviceable() {
    exercise_callback_lanes(None);
}

#[test]
fn live_http_oidc_late_claims_and_store_callbacks_are_drained_without_token_commit() {
    for phase in [0, 3] {
        exercise_callback_lanes(Some(phase));
    }
}
