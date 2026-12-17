//! Exercises the real restore/envelope/blob consumers. External providers are
//! bounded in-memory fixtures, not a durability or deployment attestation.

use super::*;
use std::future::{Future, poll_fn};
use std::task::Poll;

use crate::http_auth::enterprise::credentials::tests::CredentialStoreFixture;
use crate::http_auth::enterprise::oidc::browser::tests::{
    SESSION, SigningBrowser, configuration as browser_configuration,
};
use crate::http_auth::enterprise::oidc::tests::configuration;
use crate::http_auth::enterprise::response::tests::{profile, subject_mappings};
use crate::http_auth::enterprise::verification::OidcVerificationKeys;

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn run<T>(future: impl Future<Output = T>) -> T {
    fastmcp_core::runtime::block_on(future)
}

fn selected(fixture: &CredentialStoreFixture) -> OidcPendingFlowStore {
    let configuration = configuration();
    let mappings = subject_mappings(&configuration.profile);
    OidcPendingFlowStore::new(
        configuration,
        mappings.snapshot().clone(),
        fixture.store(),
        browser_configuration(),
    )
    .unwrap()
}

async fn prepared(store: &OidcPendingFlowStore, cx: &Cx) -> PersistedOidcAuthorization {
    store
        .prepare(cx, now(), Duration::from_secs(300), SESSION, Time::MAX)
        .await
        .unwrap()
}

async fn launched(store: &OidcPendingFlowStore, cx: &Cx) -> PersistedOidcAuthorization {
    let pending = prepared(store, cx).await;
    let browser = SigningBrowser::default();
    pending
        .launch(cx, &browser, now(), Time::MAX)
        .await
        .unwrap()
}

fn callback(pending: &PersistedOidcAuthorization, suffix: &str) -> String {
    format!(
        "{}?state={}&iss=https%3A%2F%2Fidp.example&{suffix}",
        pending.pending.configuration.redirect_uri,
        pending.pending.state.as_str(),
    )
}

fn code(outcome: OidcCallbackOutcome) -> super::super::OidcCodeGrant {
    match outcome {
        OidcCallbackOutcome::Code(grant) => grant,
        OidcCallbackOutcome::Denied(_) => panic!("expected code grant"),
    }
}

fn keys() -> OidcVerificationKeys {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../response/assertions.json")).unwrap();
    OidcVerificationKeys::from_trusted_jwks(
        "https://idp.example",
        21,
        &serde_json::to_vec(&fixtures["jwks"]).unwrap(),
    )
    .unwrap()
}

#[test]
fn oidc_protected_pending_flow_resumes_exact_get_and_native_code_request() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let original = selected(&fixture);
        let pending = prepared(&original, &cx).await;
        let revision = pending.revision();
        let url = pending.pending.authorization_url().to_owned();
        let target = pending.pending.request_target().to_owned();
        let verifier = pending.pending.verifier.as_str().to_owned();
        let expires_at = pending.expires_at();
        drop(pending);
        drop(original);

        let resumed_store = selected(&fixture);
        let resumed = resumed_store
            .resume(&cx, revision, now() + Duration::from_secs(10), Time::MAX)
            .await
            .unwrap();
        assert_eq!(resumed.pending.authorization_url(), url);
        assert_eq!(resumed.pending.request_target(), target);
        assert_eq!(resumed.expires_at(), expires_at);
        let browser = SigningBrowser::default();
        let resumed = resumed
            .launch(&cx, &browser, now() + Duration::from_secs(10), Time::MAX)
            .await
            .unwrap();
        assert_eq!(browser.authorization_url(), url);
        let reply = callback(&resumed, "code=one-use%2Bcode%3Dvalue");
        let grant = code(
            resumed
                .admit_callback(
                    &cx,
                    &reply,
                    SESSION,
                    now() + Duration::from_secs(10),
                    Time::MAX,
                )
                .await
                .unwrap(),
        );
        let ready_revision = grant.persistent_revision().unwrap();
        assert_eq!(ready_revision.generation(), revision.generation() + 3);
        let launch_digest = grant.launch_url_digest;
        let callback_digest = grant.callback_digest;
        let launch_receipt = *grant.browser_launch_receipt_digest().unwrap();
        let callback_receipt = *grant.authorization_callback_receipt_digest().unwrap();
        drop(grant);
        drop(resumed_store);
        let resumed_store = selected(&fixture);
        let grant = resumed_store
            .resume_code(
                &cx,
                ready_revision,
                now() + Duration::from_secs(20),
                Time::MAX,
            )
            .await
            .unwrap();
        assert_eq!(grant.expires_at(), expires_at);
        assert_eq!(grant.launch_url_digest, launch_digest);
        assert_eq!(grant.callback_digest, callback_digest);
        assert_eq!(grant.browser_launch_receipt_digest(), Some(&launch_receipt));
        assert_eq!(
            grant.authorization_callback_receipt_digest(),
            Some(&callback_receipt)
        );
        grant
            .admit_credential_snapshot(Some(&resumed_store.snapshot))
            .unwrap();
        let grant = grant.into_redeeming(&cx, Time::MAX).await.unwrap();
        assert!(grant.persistent_revision().is_none());
        let (request, response) = grant
            .into_token_request(
                &resumed_store.configuration.profile,
                resumed_store.configuration.response_policy,
                "protected-idp-client-secret",
                &keys(),
                now() + Duration::from_secs(20),
            )
            .unwrap();
        let form = std::str::from_utf8(request.body()).unwrap();
        assert!(form.contains("code=one-use%2Bcode%3Dvalue"));
        assert!(form.contains(&format!("code_verifier={verifier}")));
        assert_eq!(
            response.browser_launch_receipt_digest(),
            Some(&launch_receipt)
        );
        assert_eq!(
            response.authorization_callback_receipt_digest(),
            Some(&callback_receipt)
        );
        response.check_custody().unwrap();
        assert!(matches!(
            resumed_store.resume(&cx, revision, now(), Time::MAX).await,
            Err(OidcPendingFlowError::ConsumedOrChanged),
        ));
        assert!(
            resumed_store
                .resume_code(&cx, ready_revision, now(), Time::MAX)
                .await
                .is_err()
        );
        assert_eq!(
            fixture.current_revision(revision.record_id()).generation(),
            revision.generation() + 4,
        );
    });
}

#[test]
fn oidc_protected_pending_flow_refuses_configuration_and_snapshot_substitution_without_mutation() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let original = selected(&fixture);
        let pending = prepared(&original, &cx).await;
        let revision = pending.revision();
        for dimension in 0..8 {
            let mut changed = original.configuration.clone();
            let mut snapshot = original.snapshot.clone();
            match dimension {
                0 => changed.profile = profile(&["write"]),
                1 => changed.metadata_digest[0] ^= 1,
                2 => changed.registration_digest[0] ^= 1,
                3 => changed.tenant = ConfiguredTenant::Exact("other-tenant".into()),
                4 => changed.require_callback_issuer = !changed.require_callback_issuer,
                5 => changed.maximum_authentication_age = Some(Duration::from_secs(30)),
                6 => {
                    changed.response_policy =
                        crate::http_auth::enterprise::response::EnterpriseResponsePolicy::new(
                            Duration::from_secs(120),
                            Duration::from_secs(60),
                            Duration::from_secs(120),
                            Duration::ZERO,
                            Duration::from_secs(60),
                        )
                        .unwrap();
                }
                7 => snapshot = subject_mappings(&profile(&["write"])).snapshot().clone(),
                _ => unreachable!(),
            }
            let other = OidcPendingFlowStore::new(
                changed,
                snapshot,
                fixture.store(),
                browser_configuration(),
            )
            .unwrap();
            assert!(
                matches!(
                    other.resume(&cx, revision, now(), Time::MAX).await,
                    Err(OidcPendingFlowError::BindingMismatch),
                ),
                "dimension {dimension}"
            );
            assert_eq!(
                fixture.current_revision(revision.record_id()).encode(),
                revision.encode()
            );
            assert!(!fixture.store().is_quarantined());
        }
        let resumed = original
            .resume(&cx, revision, now(), Time::MAX)
            .await
            .unwrap();
        assert_eq!(
            resumed.pending.authorization_url(),
            pending.pending.authorization_url(),
        );
    });
}

#[test]
fn oidc_protected_pending_flow_closed_record_refuses_changed_challenges_and_wire_digests() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        for dimension in 0..5 {
            let pending = prepared(&store, &cx).await;
            let mut bytes = fixture
                .store()
                .read(&cx, &pending.revision(), Time::MAX)
                .await
                .unwrap()
                .into_zeroizing();
            // The fixture locates the exact committed protected verifier,
            // avoiding a test that duplicates the codec's positional arithmetic.
            let verifier = pending.pending.verifier.as_bytes();
            let offset = bytes
                .windows(verifier.len())
                .position(|part| part == verifier)
                .unwrap();
            match dimension {
                0 => bytes[PREFIX.len()] = CONSUMED,
                1 => bytes.push(0),
                2 => bytes[offset + CHALLENGE_BYTES - 1] = b'!',
                3 => bytes[offset] = if bytes[offset] == b'A' { b'B' } else { b'A' },
                4 => bytes[offset + CHALLENGE_BYTES - 1] = b'B',
                _ => unreachable!(),
            }
            let revision = fixture
                .store()
                .replace(
                    &cx,
                    &pending.revision(),
                    BoundedPlaintext::new(bytes).unwrap(),
                    Time::MAX,
                )
                .await
                .unwrap();
            assert!(
                matches!(
                    store.resume(&cx, revision, now(), Time::MAX).await,
                    Err(OidcPendingFlowError::InvalidRecord),
                ),
                "dimension {dimension}"
            );
            assert_eq!(
                fixture.current_revision(revision.record_id()).encode(),
                revision.encode()
            );
        }
    });
}

#[test]
fn oidc_protected_pending_flow_competing_cas_returns_only_one_code_grant() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let first = launched(&store, &cx).await;
        let revision = first.revision();
        let second = store.resume(&cx, revision, now(), Time::MAX).await.unwrap();
        let first_reply = callback(&first, "code=losing-code");
        let second_reply = callback(&second, "code=winning-code");
        let gate = fixture.pause_next_commit();
        let mut losing =
            std::pin::pin!(first.admit_callback(&cx, &first_reply, SESSION, now(), Time::MAX,));
        poll_fn(|task| {
            assert!(losing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        let winner = code(
            second
                .admit_callback(&cx, &second_reply, SESSION, now(), Time::MAX)
                .await
                .unwrap(),
        );
        gate.release();
        assert!(matches!(
            losing.await,
            Err(OidcPendingFlowError::ConsumedOrChanged)
        ));
        assert!(!fixture.store().is_quarantined());
        winner
            .admit_credential_snapshot(Some(&store.snapshot))
            .unwrap();
        let winner = winner.into_redeeming(&cx, Time::MAX).await.unwrap();
        let (request, _) = winner
            .into_token_request(
                &store.configuration.profile,
                store.configuration.response_policy,
                "protected-client-secret",
                &keys(),
                now(),
            )
            .unwrap();
        assert!(
            std::str::from_utf8(request.body())
                .unwrap()
                .contains("code=winning-code")
        );
        assert_eq!(
            fixture.current_revision(revision.record_id()).generation(),
            revision.generation() + 2
        );
        assert!(matches!(
            store.resume(&cx, revision, now(), Time::MAX).await,
            Err(OidcPendingFlowError::ConsumedOrChanged),
        ));
    });
}

#[test]
fn oidc_protected_pending_flow_malformed_denied_and_discarded_flows_are_consumed() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        for suffix in [
            "code=ok&state=duplicate",
            "code=ok#error",
            "error=access_denied",
        ] {
            let pending = launched(&store, &cx).await;
            let revision = pending.revision();
            let reply = callback(&pending, suffix);
            let result = pending
                .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                .await;
            if suffix == "error=access_denied" {
                assert!(matches!(
                    result,
                    Ok(OidcCallbackOutcome::Denied(
                        super::super::OidcAuthorizationError::AccessDenied,
                    ))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(OidcPendingFlowError::CodeFlow(
                        OidcCodeFlowError::CallbackRejected,
                    ))
                ));
            }
            let consumed = fixture.current_revision(revision.record_id());
            assert_eq!(consumed.generation(), revision.generation() + 1);
            let record = fixture
                .store()
                .read(&cx, &consumed, Time::MAX)
                .await
                .unwrap();
            assert_eq!(record.as_bytes().len(), PREFIX.len() + 1 + 32);
            assert_eq!(record.as_bytes()[PREFIX.len()], CONSUMED);
            assert!(matches!(
                store.resume(&cx, revision, now(), Time::MAX).await,
                Err(OidcPendingFlowError::ConsumedOrChanged),
            ));
        }
        let pending = prepared(&store, &cx).await;
        let revision = pending.revision();
        pending.discard(&cx, Time::MAX).await.unwrap();
        assert!(matches!(
            store.resume(&cx, revision, now(), Time::MAX).await,
            Err(OidcPendingFlowError::ConsumedOrChanged),
        ));
    });
}

#[test]
fn oidc_protected_pending_flow_lost_commit_never_releases_launch_or_callback_authority() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        fixture.lose_next_commit_response();
        assert!(
            store
                .prepare(&cx, now(), Duration::from_secs(300), SESSION, Time::MAX,)
                .await
                .is_err()
        );
        assert!(fixture.store().is_quarantined());

        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let pending = launched(&store, &cx).await;
        let revision = pending.revision();
        let reply = callback(&pending, "code=never-released");
        fixture.lose_next_commit_response();
        assert!(
            pending
                .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                .await
                .is_err()
        );
        assert!(fixture.store().is_quarantined());
        assert_eq!(
            fixture.current_revision(revision.record_id()).generation(),
            revision.generation() + 1
        );
        assert!(store.resume(&cx, revision, now(), Time::MAX).await.is_err());
    });
}

#[test]
fn oidc_protected_pending_flow_expiry_and_slow_resume_do_not_restart_lifetime() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let pending = prepared(&store, &cx).await;
        let revision = pending.revision();
        assert!(matches!(
            store
                .resume(&cx, revision, now() + Duration::from_secs(300), Time::MAX)
                .await,
            Err(OidcPendingFlowError::CodeFlow(
                OidcCodeFlowError::InvalidLifetime
            )),
        ));
        let resumed = store
            .resume(&cx, revision, now() + Duration::from_secs(299), Time::MAX)
            .await
            .unwrap();
        assert!(resumed.custody.valid_until <= Instant::now() + Duration::from_secs(1));
        assert_eq!(resumed.expires_at(), pending.expires_at());

        let gate = fixture.pause_next_read();
        let mut slow = std::pin::pin!(store.resume(
            &cx,
            revision,
            now() + Duration::from_millis(299_950),
            Time::MAX,
        ));
        poll_fn(|task| {
            assert!(slow.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        std::thread::sleep(Duration::from_millis(80));
        gate.release();
        assert!(matches!(
            slow.await,
            Err(
                OidcPendingFlowError::CodeFlow(OidcCodeFlowError::InvalidLifetime)
                    | OidcPendingFlowError::Expired
            ),
        ));
        assert_eq!(
            fixture.current_revision(revision.record_id()).encode(),
            revision.encode()
        );
    });
}

#[test]
fn oidc_protected_pending_flow_cancellation_while_consuming_releases_no_grant() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    runtime.block_on(async {
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let pending = launched(&store, &cx).await;
        let revision = pending.revision();
        let reply = callback(&pending, "code=cancelled-before-commit");
        let gate = fixture.pause_next_commit();
        let mut consuming =
            std::pin::pin!(pending.admit_callback(&cx, &reply, SESSION, now(), Time::MAX,));
        poll_fn(|task| {
            assert!(consuming.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        cx.set_cancel_requested(true);
        assert!(matches!(
            consuming.await,
            Err(OidcPendingFlowError::Cancelled)
        ));
        gate.release();
        assert_eq!(
            fixture.current_revision(revision.record_id()).encode(),
            revision.encode()
        );
    });
}

#[test]
fn oidc_protected_pending_flow_grants_refuse_unbound_serializers_and_retain_quarantine_guard() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let pending = launched(&store, &cx).await;
        let reply = callback(&pending, "code=never-written-to-unbound-sink");
        let grant = code(
            pending
                .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                .await
                .unwrap(),
        );
        let mut sink = Vec::new();
        assert!(matches!(
            grant.write_token_form(&mut sink, now()),
            Err(OidcCodeFlowError::PersistentCustodyUnavailable),
        ));
        assert!(sink.is_empty());

        for after_serialization in [false, true] {
            let fixture = CredentialStoreFixture::new(&cx).await;
            let store = selected(&fixture);
            let pending = launched(&store, &cx).await;
            let revision = pending.revision();
            let reply = callback(&pending, "code=retained-custody");
            let grant = code(
                pending
                    .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                    .await
                    .unwrap(),
            );
            assert_eq!(
                grant.admit_credential_snapshot(None),
                Err(OidcCodeFlowError::PersistentCustodyUnavailable),
            );
            grant
                .admit_credential_snapshot(Some(&store.snapshot))
                .unwrap();
            let mut grant = Some(grant);
            let response = if after_serialization {
                Some(
                    grant
                        .take()
                        .unwrap()
                        .into_redeeming(&cx, Time::MAX)
                        .await
                        .unwrap()
                        .into_token_request(
                            &store.configuration.profile,
                            store.configuration.response_policy,
                            "protected-client-secret",
                            &keys(),
                            now(),
                        )
                        .unwrap()
                        .1,
                )
            } else {
                None
            };
            let consumed = fixture.current_revision(revision.record_id());
            fixture.corrupt_next_read_receipt();
            assert!(
                fixture
                    .store()
                    .read(&cx, &consumed, Time::MAX)
                    .await
                    .is_err()
            );
            assert!(fixture.store().is_quarantined());
            let check = if let Some(grant) = grant {
                grant.check_custody()
            } else {
                response.unwrap().check_custody()
            };
            assert_eq!(check, Err(OidcCodeFlowError::PersistentCustodyUnavailable));
        }
    });
}

#[test]
fn oidc_protected_code_ready_requires_claim_and_only_one_resumed_owner_serializes() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let pending = launched(&store, &cx).await;
        let reply = callback(&pending, "code=restart-safe-code");
        let grant = code(
            pending
                .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                .await
                .unwrap(),
        );
        let revision = grant.persistent_revision().unwrap();
        assert!(matches!(
            grant.into_token_request(
                &store.configuration.profile,
                store.configuration.response_policy,
                "protected-client-secret",
                &keys(),
                now(),
            ),
            Err(
                crate::http_auth::enterprise::response::EnterpriseExchangeError::CodeFlowRejected(
                    OidcCodeFlowError::PersistentCustodyUnavailable,
                )
            ),
        ));
        assert_eq!(
            fixture.current_revision(revision.record_id()).encode(),
            revision.encode()
        );

        let first = store
            .resume_code(&cx, revision, now(), Time::MAX)
            .await
            .unwrap();
        let second = store
            .resume_code(&cx, revision, now(), Time::MAX)
            .await
            .unwrap();
        let gate = fixture.pause_next_commit();
        let mut losing = std::pin::pin!(first.into_redeeming(&cx, Time::MAX));
        poll_fn(|task| {
            assert!(losing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        let winner = second.into_redeeming(&cx, Time::MAX).await.unwrap();
        gate.release();
        assert!(matches!(
            losing.await,
            Err(OidcPendingFlowError::ConsumedOrChanged)
        ));
        let (request, _) = winner
            .into_token_request(
                &store.configuration.profile,
                store.configuration.response_policy,
                "protected-client-secret",
                &keys(),
                now(),
            )
            .unwrap();
        assert!(
            std::str::from_utf8(request.body())
                .unwrap()
                .contains("code=restart-safe-code")
        );
        let consumed = fixture.current_revision(revision.record_id());
        assert_eq!(consumed.generation(), revision.generation() + 1);
        let record = fixture
            .store()
            .read(&cx, &consumed, Time::MAX)
            .await
            .unwrap();
        assert_eq!(record.as_bytes().len(), PREFIX.len() + 1 + 32);
        assert_eq!(record.as_bytes()[PREFIX.len()], CONSUMED);
        assert!(
            store
                .resume_code(&cx, revision, now(), Time::MAX)
                .await
                .is_err()
        );
        assert!(
            store
                .resume_code(&cx, consumed, now(), Time::MAX)
                .await
                .is_err()
        );
        assert!(!fixture.store().is_quarantined());
    });
}

#[test]
fn oidc_protected_code_ready_resume_rejects_drift_expiry_and_wrong_record_without_mutation() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let pending = launched(&store, &cx).await;
        assert!(matches!(
            store
                .resume_code(&cx, pending.revision(), now(), Time::MAX)
                .await,
            Err(OidcPendingFlowError::InvalidRecord),
        ));
        let reply = callback(&pending, "code=bound-code");
        let grant = code(
            pending
                .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                .await
                .unwrap(),
        );
        let revision = grant.persistent_revision().unwrap();
        drop(grant);
        for dimension in 0..3 {
            let mut changed = store.configuration.clone();
            let mut snapshot = store.snapshot.clone();
            match dimension {
                0 => changed.metadata_digest[0] ^= 1,
                1 => changed.profile = profile(&["write"]),
                2 => snapshot = subject_mappings(&profile(&["write"])).snapshot().clone(),
                _ => unreachable!(),
            }
            let other = OidcPendingFlowStore::new(
                changed,
                snapshot,
                fixture.store(),
                browser_configuration(),
            )
            .unwrap();
            assert!(
                matches!(
                    other.resume_code(&cx, revision, now(), Time::MAX).await,
                    Err(OidcPendingFlowError::BindingMismatch),
                ),
                "dimension {dimension}"
            );
            assert_eq!(
                fixture.current_revision(revision.record_id()).encode(),
                revision.encode()
            );
        }
        assert!(matches!(
            store.resume(&cx, revision, now(), Time::MAX).await,
            Err(OidcPendingFlowError::InvalidRecord),
        ));
        assert!(matches!(
            store
                .resume_code(&cx, revision, now() + Duration::from_secs(300), Time::MAX)
                .await,
            Err(OidcPendingFlowError::CodeFlow(
                OidcCodeFlowError::InvalidLifetime
            )),
        ));
        assert!(matches!(
            store
                .resume_code(&cx, revision, now() - Duration::from_secs(1), Time::MAX)
                .await,
            Err(OidcPendingFlowError::CodeFlow(
                OidcCodeFlowError::InvalidLifetime
            )),
        ));
        assert_eq!(
            fixture.current_revision(revision.record_id()).encode(),
            revision.encode()
        );
        let grant = store
            .resume_code(&cx, revision, now() + Duration::from_secs(299), Time::MAX)
            .await
            .unwrap();
        assert!(grant.custody_deadline().unwrap() <= Instant::now() + Duration::from_secs(1));
        assert!(!fixture.store().is_quarantined());
    });
}

#[test]
fn oidc_protected_code_ready_record_refuses_noncanonical_and_overbound_payloads() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        for dimension in 0..8 {
            let pending = launched(&store, &cx).await;
            let verifier = pending.pending.verifier.as_str().to_owned();
            let reply = callback(&pending, "code=bounded-code");
            let grant = code(
                pending
                    .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                    .await
                    .unwrap(),
            );
            let revision = grant.persistent_revision().unwrap();
            let callback_receipt = *grant.authorization_callback_receipt_digest().unwrap();
            let mut bytes = fixture
                .store()
                .read(&cx, &revision, Time::MAX)
                .await
                .unwrap()
                .into_zeroizing();
            let verifier_offset = bytes
                .windows(verifier.len())
                .position(|part| part == verifier.as_bytes())
                .unwrap();
            let receipt_offset = bytes
                .windows(callback_receipt.len())
                .position(|part| part == &callback_receipt[..])
                .unwrap();
            match dimension {
                0 => bytes[PREFIX.len()] = PENDING,
                1 => bytes.push(0),
                2 => bytes[CODE_RECORD_FIXED_BYTES - 4..CODE_RECORD_FIXED_BYTES]
                    .copy_from_slice(&u32::MAX.to_be_bytes()),
                3 => bytes[CODE_RECORD_FIXED_BYTES] = 0,
                4 => bytes[verifier_offset + CHALLENGE_BYTES - 1] = b'B',
                5 => bytes.truncate(CODE_RECORD_FIXED_BYTES),
                6 => bytes.resize(MAX_CODE_RECORD_BYTES + 1, b'a'),
                7 => bytes[receipt_offset] ^= 1,
                _ => unreachable!(),
            }
            let changed = fixture
                .store()
                .replace(
                    &cx,
                    &revision,
                    BoundedPlaintext::new(bytes).unwrap(),
                    Time::MAX,
                )
                .await
                .unwrap();
            let expected = if dimension == 7 {
                OidcPendingFlowError::BindingMismatch
            } else {
                OidcPendingFlowError::InvalidRecord
            };
            assert!(
                matches!(
                    store.resume_code(&cx, changed, now(), Time::MAX).await,
                    Err(error) if error == expected,
                ),
                "dimension {dimension}"
            );
            assert_eq!(
                fixture.current_revision(revision.record_id()).encode(),
                changed.encode()
            );
        }
    });
}

#[test]
fn oidc_protected_code_ready_uncertain_claim_returns_no_redemption_authority() {
    run(async {
        let cx = Cx::current().unwrap();
        let fixture = CredentialStoreFixture::new(&cx).await;
        let store = selected(&fixture);
        let pending = launched(&store, &cx).await;
        let reply = callback(&pending, "code=ambiguous-claim");
        let grant = code(
            pending
                .admit_callback(&cx, &reply, SESSION, now(), Time::MAX)
                .await
                .unwrap(),
        );
        let revision = grant.persistent_revision().unwrap();
        fixture.lose_next_commit_response();
        assert!(grant.into_redeeming(&cx, Time::MAX).await.is_err());
        assert!(fixture.store().is_quarantined());
        assert_eq!(
            fixture.current_revision(revision.record_id()).generation(),
            revision.generation() + 1
        );
        assert!(
            store
                .resume_code(&cx, revision, now(), Time::MAX)
                .await
                .is_err()
        );
    });
}

/// Uses the existing fixture's admitted OIDC configuration, then prepares new
/// random challenges through the public protected flow. The returned fixture
/// keeps its restore authority alive independently of the credential provider.
pub(in crate::http_auth::enterprise) fn browser_grant_for_exchange<'a>(
    cx: &'a Cx,
    profile: crate::http_auth::enterprise::policy::EnterpriseProfile,
    policy: crate::http_auth::enterprise::response::EnterpriseResponsePolicy,
    snapshot: &'a EnterpriseIdentitySnapshotKey,
) -> std::pin::Pin<Box<dyn Future<Output = (CredentialStoreFixture, OidcCodeGrant, String)> + 'a>> {
    Box::pin(async move {
        let local = super::super::tests::grant_for_exchange(profile, policy, 0x22);
        let configuration = local.configuration.clone();
        drop(local);
        let fixture = CredentialStoreFixture::new(cx).await;
        let store = OidcPendingFlowStore::new(
            configuration,
            snapshot.clone(),
            fixture.store(),
            browser_configuration(),
        )
        .unwrap();
        let pending = store
            .prepare(cx, now(), Duration::from_secs(300), SESSION, Time::MAX)
            .await
            .unwrap();
        let browser = SigningBrowser::default();
        let pending = pending
            .launch(cx, &browser, now(), Time::MAX)
            .await
            .unwrap();
        let url = browser.authorization_url();
        let nonce = url
            .split_once('?')
            .unwrap()
            .1
            .split('&')
            .find_map(|field| field.strip_prefix("nonce="))
            .unwrap()
            .to_owned();
        let reply = callback(&pending, "code=one-time%2Bcode%3Dvalue");
        let grant = code(
            pending
                .admit_callback(cx, &reply, SESSION, now(), Time::MAX)
                .await
                .unwrap(),
        );
        assert!(grant.browser_launch_receipt_digest().is_some());
        assert!(grant.authorization_callback_receipt_digest().is_some());
        assert!(grant.persistent_revision().is_some());
        (fixture, grant, nonce)
    })
}
