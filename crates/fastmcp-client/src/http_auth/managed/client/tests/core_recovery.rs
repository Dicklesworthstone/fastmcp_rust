//! Managed core recovery against a real OAuth login and native TLS peer.

use super::*;
use std::ops::ControlFlow;

use crate::http_executor::{ModernHttpSubscriptionListenEvent, ModernHttpSubscriptionTermination};
use crate::{HttpSubscriptionRecoveryPolicy, HttpSubscriptionWatchEvent};
use fastmcp_protocol::{RequestId, SubscriptionFilter};

const PAYLOAD_BYTES: usize = 64 * 1024;

fn assert_send<F: Future + Send>(future: F) -> F {
    future
}

fn filter() -> SubscriptionFilter {
    SubscriptionFilter {
        tools_list_changed: Some(true),
        ..SubscriptionFilter::default()
    }
}

fn policy(reconnections: usize) -> HttpSubscriptionRecoveryPolicy {
    HttpSubscriptionRecoveryPolicy::new(
        reconnections,
        Duration::from_secs(30),
        Duration::from_millis(1),
        Duration::from_millis(4),
    )
    .unwrap()
}

fn frame(value: Value) -> String {
    format!("data: {value}\n\n")
}

fn ack(id: &Value, accepted: Value) -> String {
    frame(json!({
        "jsonrpc":"2.0",
        "method":"notifications/subscriptions/acknowledged",
        "params":{
            "notifications":accepted,
            "_meta":{"io.modelcontextprotocol/subscriptionId":id}
        }
    }))
}

fn changed(id: &Value) -> String {
    frame(json!({
        "jsonrpc":"2.0",
        "method":"notifications/tools/list_changed",
        "params":{"_meta":{"io.modelcontextprotocol/subscriptionId":id}}
    }))
}

fn terminal(id: &Value, cancelled: bool) -> String {
    if cancelled {
        frame(json!({
            "jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{
                "requestId":id,
                "_meta":{"io.modelcontextprotocol/subscriptionId":id}
            }
        }))
    } else {
        frame(json!({
            "jsonrpc":"2.0","id":id,
            "result":{
                "resultType":"complete",
                "_meta":{"io.modelcontextprotocol/subscriptionId":id}
            }
        }))
    }
}

fn label(event: &HttpSubscriptionWatchEvent) -> &'static str {
    match event {
        HttpSubscriptionWatchEvent::Stream {
            event: ModernHttpSubscriptionListenEvent::Acknowledged { .. },
            ..
        } => "ack",
        HttpSubscriptionWatchEvent::Stream {
            event: ModernHttpSubscriptionListenEvent::Notification(_),
            ..
        } => "notification",
        HttpSubscriptionWatchEvent::ObservationGap { .. } => "gap",
        HttpSubscriptionWatchEvent::Recovered { .. } => "recovered",
        _ => panic!("peer terminals must be returned separately from callbacks"),
    }
}

async fn listen(peer: &Peer) -> (TlsStream, Value) {
    let (stream, request, headers) = peer.mcp_request("subscriptions/listen", "access-one").await;
    assert!(!headers.contains_key("last-event-id"));
    (stream, request)
}

async fn finite(stream: &mut TlsStream, events: &str) {
    extension_reply(stream, "text/event-stream", events).await;
}

async fn gap(peer: &Peer) -> Value {
    let (mut stream, request) = listen(peer).await;
    finite(
        &mut stream,
        &ack(&request["id"], json!({"toolsListChanged":true})),
    )
    .await;
    request
}

#[test]
fn recovering_core_events_keep_one_grant_fresh_ids_and_invalidate_the_finished_cache() {
    for renew_after_gap in [false, true] {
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
            let requested = SubscriptionFilter {
                prompts_list_changed: Some(true),
                ..filter()
            };
            let mut seen = Vec::new();
            let mut first_id: Option<RequestId> = None;
            let mut observer = |event: &HttpSubscriptionWatchEvent| {
                seen.push(label(event));
                match event {
                    HttpSubscriptionWatchEvent::Stream {
                        request_id,
                        event: ModernHttpSubscriptionListenEvent::Acknowledged { accepted_filter },
                    } => {
                        assert_eq!(accepted_filter.tools_list_changed, Some(true));
                        assert_eq!(accepted_filter.prompts_list_changed, None);
                        first_id = Some(request_id.clone());
                    }
                    HttpSubscriptionWatchEvent::ObservationGap {
                        previous_request_id,
                        reconnection_attempt,
                    } => {
                        assert_eq!(Some(previous_request_id), first_id.as_ref());
                        assert_eq!(*reconnection_attempt, 1);
                        if renew_after_gap {
                            force_renewal(&session);
                        }
                    }
                    HttpSubscriptionWatchEvent::Recovered {
                        previous_request_id,
                        request_id,
                        reconnection_attempt,
                        accepted_filter,
                    } => {
                        assert_eq!(Some(previous_request_id), first_id.as_ref());
                        assert_ne!(request_id, previous_request_id);
                        assert_eq!(*reconnection_attempt, 1);
                        assert_eq!(accepted_filter.tools_list_changed, Some(true));
                        assert_eq!(accepted_filter.prompts_list_changed, None);
                    }
                    _ => {}
                }
                ControlFlow::Continue(())
            };
            let (result, ()) = Box::pin(pair(
                assert_send(client.listen_core_events_recovering(
                    &cx,
                    requested,
                    policy(2),
                    16,
                    PAYLOAD_BYTES,
                    &mut observer,
                )),
                async {
                    let (mut stream, first) = listen(&peer).await;
                    assert_eq!(
                        first["params"]["notifications"],
                        json!({"toolsListChanged":true,"promptsListChanged":true})
                    );
                    finite(
                        &mut stream,
                        &(ack(&first["id"], json!({"toolsListChanged":true}))
                            + &changed(&first["id"])),
                    )
                    .await;
                    let (mut stream, second) = listen(&peer).await;
                    assert_ne!(second["id"], first["id"]);
                    assert_eq!(
                        second["params"]["notifications"],
                        first["params"]["notifications"]
                    );
                    finite(
                        &mut stream,
                        &(ack(&second["id"], json!({"toolsListChanged":true}))
                            + &changed(&second["id"])
                            + &terminal(&second["id"], false)),
                    )
                    .await;
                },
            ))
            .await;
            assert!(matches!(
                result,
                Ok(Some(ModernHttpSubscriptionTermination::Complete(_)))
            ));
            assert_eq!(
                seen,
                ["ack", "notification", "gap", "recovered", "notification"]
            );
            assert_eq!(client.cached_credential_generation(), None);
            peer.no_more(&cx).await;
            // Even successful observation retires its native client/cursors.
            // A due renewal is performed by this new explicit operation only.
            let token = if renew_after_gap {
                "access-two"
            } else {
                "access-one"
            };
            let (listed, ()) = pair(client.list_tools(&cx, None), async {
                if renew_after_gap {
                    peer.token("refresh_token", true).await;
                }
                peer.discovery(token).await;
                peer.catalog(token, "after-gap").await;
            })
            .await;
            assert_catalog(listed.unwrap(), "after-gap");
            assert_eq!(
                client.cached_credential_generation(),
                Some(if renew_after_gap { 2 } else { 1 })
            );
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn gap_observer_stop_cancellation_logout_revocation_or_panic_never_opens_a_replacement() {
    for cause in 0..5 {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let credential = session.credential(&cx).await.unwrap().credential().clone();
            let mut client = ManagedHttpClient::new(
                session.clone(),
                peer.client_builder(),
                Duration::from_secs(30),
            )
            .unwrap();
            warmup(&cx, &peer, &mut client).await;
            let cancellation = McpRequestCancellation::new();
            let mut seen = Vec::new();
            let mut observer = |event: &HttpSubscriptionWatchEvent| {
                seen.push(label(event));
                if matches!(event, HttpSubscriptionWatchEvent::ObservationGap { .. }) {
                    match cause {
                        0 => {}
                        1 => {
                            cancellation.cancel();
                        }
                        2 => session.close(),
                        3 => credential.revoke(),
                        _ => panic!("private gap observer panic"),
                    }
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            };
            let (result, _) = Box::pin(pair(
                client.listen_core_events_recovering_with_cancellation(
                    &cx,
                    &cancellation,
                    filter(),
                    policy(2),
                    16,
                    PAYLOAD_BYTES,
                    &mut observer,
                ),
                gap(&peer),
            ))
            .await;
            assert!(!format!("{result:?}").contains("private gap observer panic"));
            match (cause, result) {
                (0, Ok(None))
                | (1, Err(ManagedHttpClientError::Session(OAuthSessionError::Cancelled)))
                | (2, Err(ManagedHttpClientError::Session(OAuthSessionError::Closed)))
                | (3, Err(ManagedHttpClientError::Session(OAuthSessionError::LoginRequired)))
                | (
                    4,
                    Err(ManagedHttpClientError::Request {
                        code: Some(McpErrorCode::InternalError),
                    }),
                ) => {}
                _ => panic!("wrong managed gap-observer stop reason"),
            }
            assert_eq!(seen, ["ack", "gap"]);
            assert_eq!(client.cached_credential_generation(), None);
            assert!(!cx.is_cancel_requested());
            if cause <= 1 || cause == 4 {
                assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
            }
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn recovery_never_repeats_authorization_malformed_partial_or_uncorrelated_responses() {
    for cause in 0..8 {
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
            let mut seen = Vec::new();
            let mut observer = |event: &HttpSubscriptionWatchEvent| {
                seen.push(label(event));
                ControlFlow::Continue(())
            };
            let (result, ()) = Box::pin(pair(
                client.listen_core_events_recovering(
                    &cx,
                    filter(),
                    policy(4),
                    32,
                    PAYLOAD_BYTES,
                    &mut observer,
                ),
                async {
                    peer.discovery("access-one").await;
                    let first = gap(&peer).await;
                    let (mut stream, second) = listen(&peer).await;
                    assert_ne!(second["id"], first["id"]);
                    if cause <= 1 {
                        reply(
                            &mut stream,
                            if cause == 0 { 401 } else { 403 },
                            json!({"error":"private authorization rejection"}),
                        )
                        .await;
                        return;
                    }
                    let valid_ack = ack(&second["id"], json!({"toolsListChanged":true}));
                    let events = match cause {
                        2 => valid_ack + "data: {not-json}\n\n",
                        3 => valid_ack + "data: {",
                        4 => ack(&second["id"], json!({"promptsListChanged":true})),
                        5 => valid_ack + &changed(&json!("foreign-subscription")),
                        6 => changed(&second["id"]),
                        _ => String::new(),
                    };
                    finite(&mut stream, &events).await;
                },
            ))
            .await;
            assert!(result.is_err());
            assert!(!format!("{result:?}").contains("private authorization rejection"));
            assert_eq!(
                seen,
                if matches!(cause, 2 | 3 | 5) {
                    vec!["ack", "gap", "recovered"]
                } else {
                    vec!["ack", "gap"]
                }
            );
            assert_eq!(client.cached_credential_generation(), None);
            assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn recovery_returns_correlated_peer_terminals_without_observing_or_reconnecting_them() {
    for cancelled in [false, true] {
        for foreign in [false, true] {
            run(async {
                let cx = Cx::current().unwrap();
                let peer = Peer::new().await;
                let session = peer.login(&cx).await;
                let mut client =
                    ManagedHttpClient::new(session, peer.client_builder(), Duration::from_secs(30))
                        .unwrap();
                let mut seen = Vec::new();
                let mut observer = |event: &HttpSubscriptionWatchEvent| {
                    seen.push(label(event));
                    ControlFlow::Continue(())
                };
                let (result, ()) = Box::pin(pair(
                    client.listen_core_events_recovering(
                        &cx,
                        filter(),
                        policy(2),
                        16,
                        PAYLOAD_BYTES,
                        &mut observer,
                    ),
                    async {
                        peer.discovery("access-one").await;
                        let (mut stream, request) = listen(&peer).await;
                        let terminal_id = if foreign {
                            json!("foreign-subscription")
                        } else {
                            request["id"].clone()
                        };
                        finite(
                            &mut stream,
                            &(ack(&request["id"], json!({"toolsListChanged":true}))
                                + &terminal(&terminal_id, cancelled)
                                + &changed(&request["id"])),
                        )
                        .await;
                    },
                ))
                .await;
                if foreign {
                    assert!(result.is_err());
                } else {
                    assert!(matches!(
                        (cancelled, result),
                        (
                            false,
                            Ok(Some(ModernHttpSubscriptionTermination::Complete(_)))
                        ) | (
                            true,
                            Ok(Some(ModernHttpSubscriptionTermination::Cancelled(_)))
                        )
                    ));
                }
                assert_eq!(seen, ["ack"]);
                assert_eq!(client.cached_credential_generation(), None);
                peer.no_more(&cx).await;
            });
        }
    }
}

#[test]
fn recovery_notification_budget_is_shared_by_initial_ack_gap_and_recovered_ack() {
    for maximum in [2, 3] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client =
                ManagedHttpClient::new(session, peer.client_builder(), Duration::from_secs(30))
                    .unwrap();
            let mut seen = Vec::new();
            let mut observer = |event: &HttpSubscriptionWatchEvent| {
                seen.push(label(event));
                ControlFlow::Continue(())
            };
            let (result, ()) = Box::pin(pair(
                client.listen_core_events_recovering(
                    &cx,
                    filter(),
                    policy(2),
                    maximum,
                    PAYLOAD_BYTES,
                    &mut observer,
                ),
                async {
                    peer.discovery("access-one").await;
                    gap(&peer).await;
                    let (mut stream, request) = listen(&peer).await;
                    finite(
                        &mut stream,
                        &(ack(&request["id"], json!({"toolsListChanged":true}))
                            + &terminal(&request["id"], false)),
                    )
                    .await;
                },
            ))
            .await;
            assert_eq!(result.is_ok(), maximum == 3);
            assert_eq!(
                seen,
                if maximum == 3 {
                    vec!["ack", "gap", "recovered"]
                } else {
                    vec!["ack", "gap"]
                }
            );
            if maximum == 2 {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Request {
                        code: Some(McpErrorCode::InvalidRequest)
                    })
                ));
            }
            assert_eq!(client.cached_credential_generation(), None);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn recovery_byte_budget_admits_the_exact_ack_payload_before_callback_delivery() {
    let encoded_filter_bytes = serde_json::to_vec(&filter()).unwrap().len();
    for available in [encoded_filter_bytes - 1, encoded_filter_bytes] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client =
                ManagedHttpClient::new(session, peer.client_builder(), Duration::from_secs(30))
                    .unwrap();
            let mut seen = Vec::new();
            let mut observer = |event: &HttpSubscriptionWatchEvent| {
                seen.push(label(event));
                ControlFlow::Break(())
            };
            let (result, ()) = Box::pin(pair(
                client.listen_core_events_recovering(
                    &cx,
                    filter(),
                    policy(2),
                    16,
                    available,
                    &mut observer,
                ),
                async {
                    peer.discovery("access-one").await;
                    gap(&peer).await;
                },
            ))
            .await;
            if available == encoded_filter_bytes {
                assert!(matches!(result, Ok(None)));
                assert_eq!(seen, ["ack"]);
            } else {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Request {
                        code: Some(McpErrorCode::InvalidRequest)
                    })
                ));
                assert!(seen.is_empty());
            }
            assert_eq!(client.cached_credential_generation(), None);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn recovered_acknowledgements_cannot_refund_the_original_reconnection_limit() {
    for permitted in [1, 2] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client =
                ManagedHttpClient::new(session, peer.client_builder(), Duration::from_secs(30))
                    .unwrap();
            let mut attempts = Vec::new();
            let mut observer = |event: &HttpSubscriptionWatchEvent| {
                if let HttpSubscriptionWatchEvent::ObservationGap {
                    reconnection_attempt,
                    ..
                } = event
                {
                    attempts.push(*reconnection_attempt);
                }
                ControlFlow::Continue(())
            };
            let (result, ()) = Box::pin(pair(
                client.listen_core_events_recovering(
                    &cx,
                    filter(),
                    policy(permitted),
                    16,
                    PAYLOAD_BYTES,
                    &mut observer,
                ),
                async {
                    peer.discovery("access-one").await;
                    let first = gap(&peer).await;
                    let second = gap(&peer).await;
                    assert_ne!(second["id"], first["id"]);
                    if permitted == 2 {
                        let (mut stream, third) = listen(&peer).await;
                        assert_ne!(third["id"], first["id"]);
                        assert_ne!(third["id"], second["id"]);
                        finite(
                            &mut stream,
                            &(ack(&third["id"], json!({"toolsListChanged":true}))
                                + &terminal(&third["id"], false)),
                        )
                        .await;
                    }
                },
            ))
            .await;
            assert_eq!(result.is_ok(), permitted == 2);
            assert_eq!(attempts, if permitted == 2 { vec![1, 2] } else { vec![1] });
            assert_eq!(client.cached_credential_generation(), None);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn recovering_policy_deadline_includes_silent_acquisition_stream_and_backoff() {
    // Stage 3 is the matched responsive peer. The other stages retain one
    // pending response or backoff; no host task or server cancellation is added.
    for stage in 0..4 {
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
            if stage == 0 {
                force_renewal(&session);
            }
            let cancellation = McpRequestCancellation::new();
            let mut seen = Vec::new();
            let mut observer = |event: &HttpSubscriptionWatchEvent| {
                seen.push(label(event));
                ControlFlow::Continue(())
            };
            let delay = if stage == 2 {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(1)
            };
            let recovery =
                HttpSubscriptionRecoveryPolicy::new(2, Duration::from_secs(2), delay, delay)
                    .unwrap();
            let started = Instant::now();
            let (result, held) = Box::pin(pair(
                client.listen_core_events_recovering_with_cancellation(
                    &cx, &cancellation, filter(), recovery, 16, PAYLOAD_BYTES, &mut observer,
                ),
                async {
                    if stage == 0 {
                        let (mut stream, request) = peer.next().await;
                        assert_eq!(request.target, "/token");
                        let fields = form(std::str::from_utf8(&request.body).unwrap());
                        assert_eq!(fields["grant_type"], "refresh_token");
                        stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{"
                        ).await.unwrap();
                        stream.flush().await.unwrap();
                        return Some(stream);
                    }
                    let (mut stream, request) = listen(&peer).await;
                    let events = ack(&request["id"], json!({"toolsListChanged":true}));
                    if stage == 1 {
                        stream.write_all(format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{events}",
                            events.len() + 100,
                        ).as_bytes()).await.unwrap();
                        stream.flush().await.unwrap();
                        Some(stream)
                    } else {
                        let events = if stage == 3 {
                            events + &terminal(&request["id"], false)
                        } else {
                            events
                        };
                        finite(&mut stream, &events).await;
                        None
                    }
                },
            ))
            .await;
            drop(held);
            if stage == 3 {
                assert!(matches!(
                    result,
                    Ok(Some(ModernHttpSubscriptionTermination::Complete(_)))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Session(OAuthSessionError::TimedOut)
                        | ManagedHttpClientError::Request {
                            code: Some(McpErrorCode::RequestCancelled)
                        })
                ));
                assert!(started.elapsed() >= Duration::from_secs(1));
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "the 2s recovery policy must not reset to the 30s client operation budget"
                );
            }
            assert_eq!(
                seen,
                match stage {
                    0 => Vec::new(),
                    2 => vec!["ack", "gap"],
                    _ => vec!["ack"],
                }
            );
            assert_eq!(client.cached_credential_generation(), None);
            assert!(!cancellation.is_cancel_requested());
            assert!(!cx.is_cancel_requested());
            peer.no_more(&cx).await;
        });
    }
}
