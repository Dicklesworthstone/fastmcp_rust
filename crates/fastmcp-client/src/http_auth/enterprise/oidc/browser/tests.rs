//! Signed browser receipts exercise the real RS256 verifier and protected store.
//! The private key below is the public RFC 7515 Appendix A.2 test vector,
//! encoded as PKCS#1 DER. It is not a deployment credential.
//! Source: https://www.rfc-editor.org/rfc/rfc7515#appendix-A.2
//! RFC code components are distributed under the Simplified BSD License:
//! https://trustee.ietf.org/license-info/

use super::*;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use asupersync::Cx;
use asupersync::types::Time;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fastmcp_core::persistent::PersistentBlobRevision;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde_json::json;

use crate::http_auth::enterprise::credentials::tests::CredentialStoreFixture;
use crate::http_auth::enterprise::oidc::persistence::{
    OidcPendingFlowStore, PersistedOidcAuthorization,
};
use crate::http_auth::enterprise::oidc::{OidcCallbackOutcome, tests as oidc_tests};
use crate::http_auth::enterprise::response::tests::subject_mappings;

pub(in crate::http_auth::enterprise) const SESSION: &str = "test-browser-session-7";
const TEST_RSA_PKCS1: &str = "MIIEowIBAAKCAQEAofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQIDAQABAoIBABKucaRpzQorw35SbEUAVx8dYXUdZOlJcHtiWQ-dC6V8ljxAHj_PLyzTveyI5QO_xkObCyjIL303l2cfUhPu2MFaJdjVzqACXuOrLot_eSFvxjvqVidTtAZExqFRJ9mylUVAoLvhowVWmC1On95fZCXxTUtxNEG1Xcc7m0rtzJKs45J-N_V9DP1edYH6USyPSWGp6wuA-KgHRnKKVf9GRx80JQY7nVNkL17eHoTWEwga-lwi0FEoW9Y7lDtWXYmKBWhUE-U8PGxlJf8f40493HDw1WRQ_aSLoS4QTp3rn7gYgeHEvfJdkkf0UMhlknlo53M09EFPdadQ4TlUbjqKc50CgYEA4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUcCgYEAuQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdcCgYAHAp9XcCSrn8wVkMVkKdb7DOX4IKjzdahm-ctDAJN4O_y7OW5FKebvUjdAIt2GuoTZ71iTG-7F0F-lP88jtjP4U4qe7VHoewl4MKOfXZKTe-YCS1XbNvfgwJ3Ltyl1OH9hWvu2yza7q-d5PCsDzqtm27kxuvULVeya-TEdAB1ijQKBgQCH_3r6YrVH_uCWGy6bzV1nGNOdjKc9tmkfOJmN54dxdixdpozCQ6U4OxZrsj3FcOhHBsqAHvX2uuYjagqvo3cOj1TRqNocX40omfCCMx3bD1yPPf_6TI2XECva_ggqEY2mYzmIiA5LVVmc5nrybr-lssFKneeyxN2Wq93S0iJMdQKBgCGHewxzoa1r8ZMD0LETNrToK423K377UCYqXfg5XMclbrjPbEC3YI1ZNqMtuhdBJqUnBi6tjKMF-34Xf0CUN8ncuXGO2CAYvO8PdyCixHX52ybaDjy1FtCE6yUXjoKNXKvUm7MWGsAYH6f4IegOetN5NvmUMFStCSkh7ixZLkN1";
const TEST_RSA_MODULUS: &str = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn run<T>(future: impl Future<Output = T>) -> T {
    fastmcp_core::runtime::block_on(future)
}

fn receipt_key(generation: u64, retain_until: SystemTime) -> OidcBrowserReceiptKey {
    let jwks = json!({"keys": [{
        "kty": "RSA", "kid": "browser-test", "alg": "RS256", "use": "sig",
        "n": TEST_RSA_MODULUS, "e": "AQAB",
    }]});
    OidcBrowserReceiptKey::from_trusted_jwks(
        generation,
        &serde_json::to_vec(&jwks).unwrap(),
        retain_until,
    )
    .unwrap()
}

fn selected_browser(
    active: OidcBrowserReceiptKey,
    previous: Option<OidcBrowserReceiptKey>,
) -> Arc<OidcBrowserConfiguration> {
    let verifier =
        OidcBrowserLaunchReceiptVerifier::new("browser-test-verifier", 19, active, previous)
            .unwrap();
    Arc::new(OidcBrowserConfiguration::new([31; 32], [37; 32], 41, Arc::new(verifier)).unwrap())
}

pub(in crate::http_auth::enterprise) fn configuration() -> Arc<OidcBrowserConfiguration> {
    selected_browser(receipt_key(7, now() + Duration::from_secs(3600)), None)
}

fn flow_store(
    fixture: &CredentialStoreFixture,
    browser: Arc<OidcBrowserConfiguration>,
) -> OidcPendingFlowStore {
    let oidc = oidc_tests::configuration();
    let mappings = subject_mappings(&oidc.profile);
    OidcPendingFlowStore::new(oidc, mappings.snapshot().clone(), fixture.store(), browser).unwrap()
}

fn hexadecimal(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

pub(in crate::http_auth::enterprise) fn signed_json(header: &[u8], claims: &[u8]) -> String {
    let der = URL_SAFE_NO_PAD.decode(TEST_RSA_PKCS1).unwrap();
    let key = RsaKeyPair::from_der(&der).unwrap();
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims),
    );
    let mut signature = vec![0_u8; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

#[derive(Clone, Copy, Default)]
enum BrowserMode {
    #[default]
    Valid,
    NotLaunched,
    Unknown,
    WrongDigest,
    WrongType,
    ExtraClaim,
    WrongDispatch,
    WrongVersion,
    WrongKey,
    CorruptSignature,
    DuplicateHeader,
    DuplicateClaim,
    CancelBeforeReturn,
    Pending,
}

pub(in crate::http_auth::enterprise) struct SigningBrowser {
    mode: BrowserMode,
    calls: AtomicUsize,
    captured: Mutex<Option<CapturedLaunch>>,
    before_reply: Option<Arc<dyn Fn() + Send + Sync>>,
}

struct CapturedLaunch {
    url: String,
    target: String,
    capability: PersistentBlobRevision,
    request_digest: [u8; 32],
    receipt: String,
}

impl Default for SigningBrowser {
    fn default() -> Self {
        Self::with_mode(BrowserMode::Valid)
    }
}

impl SigningBrowser {
    fn with_mode(mode: BrowserMode) -> Self {
        Self {
            mode,
            calls: AtomicUsize::new(0),
            captured: Mutex::new(None),
            before_reply: None,
        }
    }

    pub(in crate::http_auth::enterprise) fn authorization_url(&self) -> String {
        self.captured.lock().unwrap().as_ref().unwrap().url.clone()
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    fn capability(&self) -> PersistentBlobRevision {
        self.captured.lock().unwrap().as_ref().unwrap().capability
    }

    fn callback(&self, suffix: &str) -> String {
        let url = self.authorization_url();
        let query = url.split_once('?').unwrap().1;
        let state = query
            .split('&')
            .find_map(|field| field.strip_prefix("state="))
            .unwrap();
        format!(
            "https://client.example/callback?state={state}&iss=https%3A%2F%2Fidp.example&{suffix}",
        )
    }
}

impl EnterpriseIdentityAssertionBackend for SigningBrowser {
    fn start<'a>(
        &'a self,
        cx: &'a Cx,
        launch: OidcBrowserAuthorizationLaunch<'a>,
    ) -> Pin<Box<dyn Future<Output = OidcBrowserLaunchOutcome> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::AcqRel);
            assert_eq!(launch.method(), "GET");
            assert_eq!(
                launch.authorization_endpoint(),
                "https://idp.example/authorize"
            );
            assert_eq!(launch.browser_session_reference(), SESSION);
            assert!(launch.deadline() < Time::MAX);
            assert!(launch.deadline() > cx.now());
            assert_eq!(
                launch.request_target(),
                launch
                    .authorization_url()
                    .strip_prefix("https://idp.example")
                    .unwrap(),
            );
            let mut request_digest = launch.request_digest();
            if matches!(self.mode, BrowserMode::WrongDigest) {
                request_digest[0] ^= 1;
            }
            let mut header = json!({
                "alg": "RS256", "kid": "browser-test",
                "typ": "fastmcp-oidc-browser-launch+jwt",
            });
            let mut claims = json!({
                "version": 1, "dispatch": "launched",
                "request_sha256": hexadecimal(&request_digest),
            });
            match self.mode {
                BrowserMode::WrongType => header["typ"] = json!("JWT"),
                BrowserMode::WrongKey => header["kid"] = json!("unselected-key"),
                BrowserMode::ExtraClaim => claims["code"] = json!("untrusted-code"),
                BrowserMode::WrongDispatch => claims["dispatch"] = json!("unknown"),
                BrowserMode::WrongVersion => claims["version"] = json!(2),
                _ => {}
            }
            let header = if matches!(self.mode, BrowserMode::DuplicateHeader) {
                br#"{"alg":"RS256","alg":"RS256","kid":"browser-test","typ":"fastmcp-oidc-browser-launch+jwt"}"#.to_vec()
            } else {
                serde_json::to_vec(&header).unwrap()
            };
            let claims = if matches!(self.mode, BrowserMode::DuplicateClaim) {
                format!(
                    r#"{{"version":1,"version":1,"dispatch":"launched","request_sha256":"{}"}}"#,
                    hexadecimal(&request_digest),
                )
                .into_bytes()
            } else {
                serde_json::to_vec(&claims).unwrap()
            };
            let mut compact = signed_json(&header, &claims);
            if matches!(self.mode, BrowserMode::CorruptSignature) {
                let (input, signature) = compact.rsplit_once('.').unwrap();
                let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
                signature[0] ^= 1;
                compact = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));
            }
            *self.captured.lock().unwrap() = Some(CapturedLaunch {
                url: launch.authorization_url().to_owned(),
                target: launch.request_target().to_owned(),
                capability: launch.capability(),
                request_digest: launch.request_digest(),
                receipt: compact.clone(),
            });
            if let Some(hook) = &self.before_reply {
                hook();
            }
            match self.mode {
                BrowserMode::NotLaunched => OidcBrowserLaunchOutcome::NotLaunched,
                BrowserMode::Unknown => OidcBrowserLaunchOutcome::Unknown,
                BrowserMode::Pending => std::future::pending().await,
                mode => {
                    if matches!(mode, BrowserMode::CancelBeforeReturn) {
                        cx.set_cancel_requested(true);
                    }
                    OidcBrowserLaunchOutcome::Launched(
                        OidcBrowserLaunchReceipt::from_compact_jws(&compact).unwrap(),
                    )
                }
            }
        })
    }
}

async fn prepared(store: &OidcPendingFlowStore, cx: &Cx) -> PersistedOidcAuthorization {
    store
        .prepare(cx, now(), Duration::from_secs(300), SESSION, Time::MAX)
        .await
        .unwrap()
}

#[test]
fn oidc_browser_signed_launch_precedes_callback_and_receipts_survive_code_restart() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = flow_store(&fixture, configuration());
        let first = prepared(&store, &cx).await;
        let prepared_revision = first.revision();
        drop(first);
        let resumed = store
            .resume(&cx, prepared_revision, now(), Time::MAX)
            .await
            .unwrap();
        let browser = SigningBrowser::default();
        let awaiting = resumed
            .launch(&cx, &browser, now(), Time::MAX)
            .await
            .unwrap();
        assert_eq!(browser.calls(), 1);
        assert_eq!(
            browser.capability().generation(),
            prepared_revision.generation() + 1
        );
        assert_eq!(
            awaiting.revision().generation(),
            prepared_revision.generation() + 2
        );
        let receipt_digest = {
            let captured = browser.captured.lock().unwrap();
            let captured = captured.as_ref().unwrap();
            assert_eq!(
                captured.target,
                captured.url.strip_prefix("https://idp.example").unwrap()
            );
            assert_ne!(captured.request_digest, [0; 32]);
            super::super::digest(captured.receipt.as_bytes(), 16 * 1024).unwrap()
        };
        let awaiting_revision = awaiting.revision();
        drop(awaiting);
        drop(store);
        let store = flow_store(&fixture, configuration());
        let awaiting = store
            .resume(
                &cx,
                awaiting_revision,
                now() + Duration::from_secs(10),
                Time::MAX,
            )
            .await
            .unwrap();
        let callback = browser.callback("code=browser-bound-code");
        let OidcCallbackOutcome::Code(grant) = awaiting
            .admit_callback(
                &cx,
                &callback,
                SESSION,
                now() + Duration::from_secs(10),
                Time::MAX,
            )
            .await
            .unwrap()
        else {
            panic!("expected a protected code grant");
        };
        assert_eq!(grant.browser_launch_receipt_digest(), Some(&receipt_digest));
        let callback_receipt = *grant.authorization_callback_receipt_digest().unwrap();
        let code_revision = grant.persistent_revision().unwrap();
        assert_eq!(
            code_revision.generation(),
            prepared_revision.generation() + 3
        );
        drop(grant);
        drop(store);
        let store = flow_store(&fixture, configuration());
        let grant = store
            .resume_code(
                &cx,
                code_revision,
                now() + Duration::from_secs(20),
                Time::MAX,
            )
            .await
            .unwrap();
        assert_eq!(grant.browser_launch_receipt_digest(), Some(&receipt_digest));
        assert_eq!(
            grant.authorization_callback_receipt_digest(),
            Some(&callback_receipt)
        );
        assert_eq!(grant.expires_at(), now() + Duration::from_secs(300));
        assert_eq!(browser.calls(), 1);
    });
}

#[test]
fn oidc_browser_competing_prepared_owners_dispatch_exactly_once() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = flow_store(&fixture, configuration());
        let first = prepared(&store, &cx).await;
        let revision = first.revision();
        let second = store.resume(&cx, revision, now(), Time::MAX).await.unwrap();
        let losing_browser = SigningBrowser::default();
        let winning_browser = SigningBrowser::default();
        let gate = fixture.pause_next_commit();
        let mut losing = std::pin::pin!(first.launch(&cx, &losing_browser, now(), Time::MAX,));
        poll_fn(|task| {
            assert!(losing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(losing_browser.calls(), 0);
        let winner = second
            .launch(&cx, &winning_browser, now(), Time::MAX)
            .await
            .unwrap();
        gate.release();
        assert!(losing.await.is_err());
        assert_eq!(losing_browser.calls(), 0);
        assert_eq!(winning_browser.calls(), 1);
        let callback = winning_browser.callback("code=only-launched-owner");
        assert!(matches!(
            winner
                .admit_callback(&cx, &callback, SESSION, now(), Time::MAX)
                .await,
            Ok(OidcCallbackOutcome::Code(_)),
        ));
        assert!(!fixture.store().is_quarantined());
    });
}

#[test]
fn oidc_browser_unverified_and_nonlaunch_outcomes_cannot_resume_or_relaunch() {
    run(async {
        let cx = Cx::current().unwrap();
        for mode in [
            BrowserMode::NotLaunched,
            BrowserMode::Unknown,
            BrowserMode::WrongDigest,
            BrowserMode::WrongType,
            BrowserMode::ExtraClaim,
            BrowserMode::WrongDispatch,
            BrowserMode::WrongVersion,
            BrowserMode::WrongKey,
            BrowserMode::CorruptSignature,
            BrowserMode::DuplicateHeader,
            BrowserMode::DuplicateClaim,
        ] {
            let fixture = CredentialStoreFixture::new(&cx).await;
            let store = flow_store(&fixture, configuration());
            let first = prepared(&store, &cx).await;
            let revision = first.revision();
            let duplicate = store.resume(&cx, revision, now(), Time::MAX).await.unwrap();
            let browser = SigningBrowser::with_mode(mode);
            assert!(first.launch(&cx, &browser, now(), Time::MAX).await.is_err());
            assert_eq!(browser.calls(), 1);
            let next_browser = SigningBrowser::default();
            assert!(
                duplicate
                    .launch(&cx, &next_browser, now(), Time::MAX)
                    .await
                    .is_err()
            );
            assert_eq!(next_browser.calls(), 0);
            let terminal = fixture.current_revision(revision.record_id());
            assert!(store.resume(&cx, terminal, now(), Time::MAX).await.is_err());
            assert!(
                store
                    .resume_code(&cx, terminal, now(), Time::MAX)
                    .await
                    .is_err()
            );
            let bytes = fixture
                .store()
                .read(&cx, &terminal, Time::MAX)
                .await
                .unwrap();
            assert!(
                bytes.as_bytes().len() < 64,
                "terminal state must not retain challenges"
            );
            assert!(!fixture.store().is_quarantined());
        }
    });
}

#[test]
fn oidc_browser_callback_before_launch_or_wrong_session_yields_no_code() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = flow_store(&fixture, configuration());
        let first = prepared(&store, &cx).await;
        let revision = first.revision();
        let duplicate = store.resume(&cx, revision, now(), Time::MAX).await.unwrap();
        let invalid = "https://client.example/callback?code=must-not-be-parsed";
        assert!(
            first
                .admit_callback(&cx, invalid, SESSION, now(), Time::MAX)
                .await
                .is_err()
        );
        let browser = SigningBrowser::default();
        assert!(
            duplicate
                .launch(&cx, &browser, now(), Time::MAX)
                .await
                .is_err()
        );
        assert_eq!(browser.calls(), 0);
        assert!(
            store
                .resume_code(
                    &cx,
                    fixture.current_revision(revision.record_id()),
                    now(),
                    Time::MAX,
                )
                .await
                .is_err()
        );

        let awaiting = prepared(&store, &cx)
            .await
            .launch(&cx, &browser, now(), Time::MAX)
            .await
            .unwrap();
        let revision = awaiting.revision();
        let callback = browser.callback("code=wrong-browser-session");
        assert!(
            awaiting
                .admit_callback(&cx, &callback, "another-browser-session", now(), Time::MAX,)
                .await
                .is_err()
        );
        let terminal = fixture.current_revision(revision.record_id());
        assert!(
            store
                .resume_code(&cx, terminal, now(), Time::MAX)
                .await
                .is_err()
        );
        assert!(store.resume(&cx, terminal, now(), Time::MAX).await.is_err());
    });
}

#[test]
fn oidc_browser_drop_during_adapter_wait_leaves_a_nonrelaunchable_attempt() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = flow_store(&fixture, configuration());
        let pending = prepared(&store, &cx).await;
        let revision = pending.revision();
        let duplicate = store.resume(&cx, revision, now(), Time::MAX).await.unwrap();
        let browser = SigningBrowser::with_mode(BrowserMode::Pending);
        {
            let mut launch = std::pin::pin!(pending.launch(&cx, &browser, now(), Time::MAX));
            poll_fn(|task| {
                assert!(launch.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(browser.calls(), 1);
        }
        let attempted = fixture.current_revision(revision.record_id());
        assert_eq!(attempted.encode(), browser.capability().encode());
        assert!(
            store
                .resume(&cx, attempted, now(), Time::MAX)
                .await
                .is_err()
        );
        assert!(
            store
                .resume_code(&cx, attempted, now(), Time::MAX)
                .await
                .is_err()
        );
        let next_browser = SigningBrowser::default();
        assert!(
            duplicate
                .launch(&cx, &next_browser, now(), Time::MAX)
                .await
                .is_err()
        );
        assert_eq!(next_browser.calls(), 0);
        let bytes = fixture
            .store()
            .read(&cx, &attempted, Time::MAX)
            .await
            .unwrap();
        assert!(bytes.as_bytes().len() < 64);
    });
}

#[test]
fn oidc_browser_unknown_launch_claim_or_receipt_commit_never_returns_callback_authority() {
    run(async {
        let cx = Cx::current().unwrap();
        for after_dispatch in [false, true] {
            let fixture = Arc::new(CredentialStoreFixture::new(&cx).await);
            let store = flow_store(&fixture, configuration());
            let pending = prepared(&store, &cx).await;
            let revision = pending.revision();
            let mut browser = SigningBrowser::default();
            if after_dispatch {
                let fixture = Arc::clone(&fixture);
                browser.before_reply = Some(Arc::new(move || fixture.lose_next_commit_response()));
            } else {
                fixture.lose_next_commit_response();
            }
            assert!(
                pending
                    .launch(&cx, &browser, now(), Time::MAX)
                    .await
                    .is_err()
            );
            assert_eq!(browser.calls(), usize::from(after_dispatch));
            assert!(fixture.store().is_quarantined());
            let current = fixture.current_revision(revision.record_id());
            assert!(store.resume(&cx, current, now(), Time::MAX).await.is_err());
            assert!(
                store
                    .resume_code(&cx, current, now(), Time::MAX)
                    .await
                    .is_err()
            );
        }
    });
}

#[test]
fn oidc_browser_retained_previous_key_resumes_original_flow_without_renewal() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let original = flow_store(&fixture, configuration());
        let pending = prepared(&original, &cx).await;
        let revision = pending.revision();
        drop(pending);
        drop(original);
        let active = || receipt_key(8, now() + Duration::from_secs(7200));
        let rotated = selected_browser(
            active(),
            Some(receipt_key(7, now() + Duration::from_secs(3600))),
        );
        let store = flow_store(&fixture, rotated);
        let pending = store
            .resume(&cx, revision, now() + Duration::from_secs(10), Time::MAX)
            .await
            .unwrap();
        assert_eq!(pending.expires_at(), now() + Duration::from_secs(300));
        let browser = SigningBrowser::default();
        let awaiting = pending
            .launch(&cx, &browser, now() + Duration::from_secs(10), Time::MAX)
            .await
            .unwrap();
        let awaiting_revision = awaiting.revision();
        drop(awaiting);
        let missing_previous = flow_store(&fixture, selected_browser(active(), None));
        assert!(
            missing_previous
                .resume(
                    &cx,
                    awaiting_revision,
                    now() + Duration::from_secs(20),
                    Time::MAX,
                )
                .await
                .is_err()
        );
        assert_eq!(
            fixture.current_revision(revision.record_id()).encode(),
            awaiting_revision.encode(),
        );
        let awaiting = store
            .resume(
                &cx,
                awaiting_revision,
                now() + Duration::from_secs(20),
                Time::MAX,
            )
            .await
            .unwrap();
        let callback = browser.callback("code=old-key-pinned");
        let OidcCallbackOutcome::Code(grant) = awaiting
            .admit_callback(
                &cx,
                &callback,
                SESSION,
                now() + Duration::from_secs(20),
                Time::MAX,
            )
            .await
            .unwrap()
        else {
            panic!("expected code");
        };
        let code_revision = grant.persistent_revision().unwrap();
        assert!(
            missing_previous
                .resume_code(
                    &cx,
                    code_revision,
                    now() + Duration::from_secs(30),
                    Time::MAX,
                )
                .await
                .is_err()
        );
        assert!(
            store
                .resume_code(
                    &cx,
                    code_revision,
                    now() + Duration::from_secs(30),
                    Time::MAX,
                )
                .await
                .is_ok()
        );
    });
}

#[test]
fn oidc_browser_rejects_short_key_retention_and_unbounded_receipts_before_effects() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let short = selected_browser(receipt_key(7, now() + Duration::from_secs(299)), None);
        let store = flow_store(&fixture, short);
        assert!(
            store
                .prepare(&cx, now(), Duration::from_secs(300), SESSION, Time::MAX,)
                .await
                .is_err()
        );
        assert!(OidcBrowserLaunchReceipt::from_compact_jws(&"a".repeat(256 * 1024)).is_err());
        assert!(OidcBrowserLaunchReceipt::from_compact_jws("").is_err());
    });
}

#[test]
fn oidc_browser_silent_and_ready_adapter_cancellation_release_no_callback_owner() {
    for cancel_at_return in [false, true] {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        runtime.block_on(async {
            let fixture = CredentialStoreFixture::new(&cx).await;
            let store = flow_store(&fixture, configuration());
            let pending = prepared(&store, &cx).await;
            let revision = pending.revision();
            let browser = SigningBrowser::with_mode(if cancel_at_return {
                BrowserMode::CancelBeforeReturn
            } else {
                BrowserMode::Pending
            });
            let mut launch = Box::pin(pending.launch(&cx, &browser, now(), Time::MAX));
            if !cancel_at_return {
                poll_fn(|task| {
                    assert!(launch.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                }).await;
                assert_eq!(browser.calls(), 1);
                cx.set_cancel_requested(true);
            }
            assert!(matches!(
                launch.await,
                Err(crate::http_auth::enterprise::oidc::persistence::OidcPendingFlowError::Cancelled),
            ));
            assert_eq!(browser.calls(), 1);
            let live = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
            let attempted = fixture.current_revision(revision.record_id());
            assert!(matches!(
                store.resume(&live, attempted, now(), Time::MAX).await,
                Err(crate::http_auth::enterprise::oidc::persistence::OidcPendingFlowError::ConsumedOrChanged),
            ));
            assert!(matches!(
                store.resume_code(&live, attempted, now(), Time::MAX).await,
                Err(crate::http_auth::enterprise::oidc::persistence::OidcPendingFlowError::InvalidRecord),
            ));
            assert_eq!(attempted.generation(), revision.generation() + 1);
        });
    }
}

#[test]
fn oidc_browser_silent_adapter_observes_the_original_finite_deadline() {
    let clock = Arc::new(asupersync::time::VirtualClock::new());
    let timer = asupersync::time::TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .with_timer_driver(timer.clone())
        .build()
        .unwrap();
    let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let fixture = runtime.block_on(CredentialStoreFixture::new(&cx));
    let store = flow_store(&fixture, configuration());
    let pending = runtime.block_on(prepared(&store, &cx));
    let revision = pending.revision();
    let browser = SigningBrowser::with_mode(BrowserMode::Pending);
    let deadline = cx.now().saturating_add_nanos(1_000_000_000);
    let mut launch = Box::pin(pending.launch(&cx, &browser, now(), deadline));
    let first = runtime.block_on(poll_fn(|task| Poll::Ready(launch.as_mut().poll(task))));
    assert!(first.is_pending());
    assert_eq!(browser.calls(), 1);
    clock.advance(1_000_000_000);
    assert!(timer.process_timers() > 0);
    let result = runtime.block_on(poll_fn(|task| Poll::Ready(launch.as_mut().poll(task))));
    let Poll::Ready(result) = result else {
        panic!("the original browser deadline must wake a silent adapter");
    };
    assert!(matches!(
        result,
        Err(crate::http_auth::enterprise::oidc::persistence::OidcPendingFlowError::TimedOut),
    ));
    drop(launch);
    let attempted = fixture.current_revision(revision.record_id());
    assert!(
        runtime
            .block_on(store.resume(&cx, attempted, now(), Time::MAX))
            .is_err()
    );
    assert!(
        runtime
            .block_on(store.resume_code(&cx, attempted, now(), Time::MAX))
            .is_err()
    );
    assert_eq!(attempted.generation(), revision.generation() + 1);
    assert_eq!(browser.calls(), 1);
    drop(store);
    drop(fixture);
    drop(cx);
    assert_eq!(timer.pending_count(), 0);
    assert!(runtime.shutdown_timeout(Duration::from_secs(2)));
}

#[test]
fn oidc_browser_valid_signature_for_another_flow_does_not_admit_a_callback() {
    struct ReplayedBrowser {
        receipt: String,
        calls: AtomicUsize,
    }
    impl EnterpriseIdentityAssertionBackend for ReplayedBrowser {
        fn start<'a>(
            &'a self,
            _cx: &'a Cx,
            _launch: OidcBrowserAuthorizationLaunch<'a>,
        ) -> Pin<Box<dyn Future<Output = OidcBrowserLaunchOutcome> + Send + 'a>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::AcqRel);
                OidcBrowserLaunchOutcome::Launched(
                    OidcBrowserLaunchReceipt::from_compact_jws(&self.receipt).unwrap(),
                )
            })
        }
    }

    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = flow_store(&fixture, configuration());
        let browser = SigningBrowser::default();
        let original = prepared(&store, &cx)
            .await
            .launch(&cx, &browser, now(), Time::MAX)
            .await
            .unwrap();
        let replay = ReplayedBrowser {
            receipt: browser
                .captured
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .receipt
                .clone(),
            calls: AtomicUsize::new(0),
        };
        let other = prepared(&store, &cx).await;
        let other_revision = other.revision();
        assert!(other.launch(&cx, &replay, now(), Time::MAX).await.is_err());
        assert_eq!(replay.calls.load(Ordering::Acquire), 1);
        let terminal = fixture.current_revision(other_revision.record_id());
        assert!(store.resume(&cx, terminal, now(), Time::MAX).await.is_err());
        assert!(
            store
                .resume_code(&cx, terminal, now(), Time::MAX)
                .await
                .is_err()
        );

        let callback = browser.callback("code=original-flow-still-valid");
        assert!(matches!(
            original
                .admit_callback(&cx, &callback, SESSION, now(), Time::MAX)
                .await,
            Ok(OidcCallbackOutcome::Code(_)),
        ));
        assert!(!fixture.store().is_quarantined());
    });
}

#[test]
fn oidc_browser_restart_rejects_adapter_and_verifier_authority_drift_without_mutation() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let original = flow_store(&fixture, configuration());
        let pending = prepared(&original, &cx).await;
        let revision = pending.revision();
        for dimension in 0..8 {
            let key = if dimension == 5 {
                let jwks = json!({"keys": [{
                    "kty": "RSA", "kid": "substituted-key", "alg": "RS256", "use": "sig",
                    "n": TEST_RSA_MODULUS, "e": "AQAB",
                }]});
                OidcBrowserReceiptKey::from_trusted_jwks(
                    7,
                    &serde_json::to_vec(&jwks).unwrap(),
                    now() + Duration::from_secs(3600),
                )
                .unwrap()
            } else {
                receipt_key(
                    if dimension == 7 { 8 } else { 7 },
                    now() + Duration::from_secs(if dimension == 6 { 1800 } else { 3600 }),
                )
            };
            let verifier = OidcBrowserLaunchReceiptVerifier::new(
                if dimension == 3 {
                    "other-verifier"
                } else {
                    "browser-test-verifier"
                },
                if dimension == 4 { 20 } else { 19 },
                key,
                None,
            )
            .unwrap();
            let browser = OidcBrowserConfiguration::new(
                if dimension == 0 { [32; 32] } else { [31; 32] },
                if dimension == 1 { [38; 32] } else { [37; 32] },
                if dimension == 2 { 42 } else { 41 },
                Arc::new(verifier),
            )
            .unwrap();
            let changed = flow_store(&fixture, Arc::new(browser));
            assert!(
                changed
                    .resume(&cx, revision, now() + Duration::from_secs(10), Time::MAX,)
                    .await
                    .is_err(),
                "authority dimension {dimension}"
            );
            assert_eq!(
                fixture.current_revision(revision.record_id()).encode(),
                revision.encode()
            );
            assert!(!fixture.store().is_quarantined());
        }
        let browser = SigningBrowser::default();
        let pending = original
            .resume(&cx, revision, now() + Duration::from_secs(10), Time::MAX)
            .await
            .unwrap();
        assert!(
            pending
                .launch(&cx, &browser, now() + Duration::from_secs(10), Time::MAX,)
                .await
                .is_ok()
        );
        assert_eq!(browser.calls(), 1);
    });
}
