//! Real OAuth/TLS coverage for operation-owned asynchronous MRTR responders.

use super::*;
use crate::{MrtrInputResponses, MrtrResponderFuture};
use fastmcp_core::McpResult;
use fastmcp_protocol::{ClientCapabilities, InputRequiredResult, RootsCapability};

const RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum Verb {
    Tool,
    Read,
    Prompt,
}

impl Verb {
    fn method(self) -> &'static str {
        match self {
            Self::Tool => "tools/call",
            Self::Read => "resources/read",
            Self::Prompt => "prompts/get",
        }
    }

    fn result(self) -> Value {
        match self {
            Self::Tool => complete(),
            Self::Read => json!({
                "resultType":"complete",
                "contents":[{"uri":"note://one","text":"hello"}],
                "ttlMs":0,"cacheScope":"private"
            }),
            Self::Prompt => json!({
                "resultType":"complete",
                "messages":[{"role":"user","content":{"type":"text","text":"hello"}}]
            }),
        }
    }
}

fn limits() -> crate::sse::SseLimits {
    crate::sse::SseLimits::with_data_lines(RESPONSE_BYTES, RESPONSE_BYTES, 4096, 4096).unwrap()
}

fn roots_builder(peer: &Peer, allowed: bool) -> ClientBuilder {
    peer.client_builder().capabilities(ClientCapabilities {
        roots: allowed.then_some(RootsCapability {
            list_changed: false,
        }),
        ..ClientCapabilities::default()
    })
}

fn answers() -> MrtrInputResponses {
    BTreeMap::from([("roots".to_owned(), json!({"roots":[]}))])
}

async fn yield_once() {
    let mut yielded = false;
    poll_fn(|task| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            task.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

fn assert_send<F: Future + Send>(future: F) -> F {
    future
}

async fn invoke<A>(
    client: &mut ManagedHttpClient,
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    deadline: Instant,
    verb: Verb,
    respond: A,
) -> Result<FinalCoreResult, ManagedHttpClientError>
where
    A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
{
    match verb {
        Verb::Tool => {
            client
                .call_tool_with_async_mrtr_retry_with_cancellation(
                    cx,
                    cancellation,
                    deadline,
                    "lookup",
                    json!({"query":"original"}),
                    limits(),
                    RESPONSE_BYTES,
                    respond,
                )
                .await
        }
        Verb::Read => {
            client
                .read_resource_with_async_mrtr_retry_with_cancellation(
                    cx,
                    cancellation,
                    deadline,
                    "note://one",
                    limits(),
                    RESPONSE_BYTES,
                    respond,
                )
                .await
        }
        Verb::Prompt => {
            client
                .get_prompt_with_async_mrtr_retry_with_cancellation(
                    cx,
                    cancellation,
                    deadline,
                    "greet",
                    HashMap::from([("name".to_owned(), "original".to_owned())]),
                    limits(),
                    RESPONSE_BYTES,
                    respond,
                )
                .await
        }
    }
}

async fn challenge(peer: &Peer, verb: Verb) -> Value {
    let (mut stream, request, _) = peer.mcp_request(verb.method(), "access-one").await;
    assert!(request["params"].get("requestState").is_none());
    assert!(request["params"].get("inputResponses").is_none());
    reply(
        &mut stream,
        200,
        json!({"jsonrpc":"2.0","id":request["id"],"result":input_required()}),
    )
    .await;
    request
}

async fn continuation(peer: &Peer, verb: Verb, first: Value) {
    let (mut stream, request, _) = peer.mcp_request(verb.method(), "access-one").await;
    assert_ne!(request["id"], first["id"]);
    assert_eq!(request["params"]["requestState"], "bound-state");
    assert_eq!(
        request["params"]["inputResponses"],
        json!({"roots":{"roots":[]}})
    );
    let mut continued = request["params"].clone();
    let fields = continued.as_object_mut().unwrap();
    fields.remove("requestState");
    fields.remove("inputResponses");
    assert_eq!(continued, first["params"]);
    reply(
        &mut stream,
        200,
        json!({"jsonrpc":"2.0","id":request["id"],"result":verb.result()}),
    )
    .await;
}

#[test]
fn async_mrtr_core_verbs_keep_original_grant_and_only_the_selected_responder() {
    for verb in [Verb::Tool, Verb::Read, Verb::Prompt] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let installed_calls = Arc::new(AtomicUsize::new(0));
            let installed = installed_calls.clone();
            let handlers = ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
                installed.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(serde_json::from_value(json!({"roots":[]})).unwrap()) })
            });
            let mut client = ManagedHttpClient::new(
                session.clone(),
                roots_builder(&peer, true).reverse_request_handlers(handlers),
                Duration::from_secs(30),
            )
            .unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let called = calls.clone();
            let owner = session.clone();
            let cancellation = McpRequestCancellation::new();
            let (result, ()) = Box::pin(pair(
                assert_send(invoke(
                    &mut client,
                    &cx,
                    &cancellation,
                    Instant::now() + Duration::from_secs(30),
                    verb,
                    move |cx, input| {
                        called.fetch_add(1, Ordering::SeqCst);
                        force_renewal(&owner);
                        Box::pin(async move {
                            yield_once().await;
                            cx.checkpoint().unwrap();
                            assert_eq!(input.input_requests().unwrap().members().len(), 1);
                            Ok(answers())
                        })
                    },
                )),
                async {
                    peer.discovery("access-one").await;
                    let first = challenge(&peer, verb).await;
                    continuation(&peer, verb, first).await;
                },
            ))
            .await;
            assert_eq!(CoreResult::Final(result.unwrap()).method(), verb.method());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(installed_calls.load(Ordering::SeqCst), 0);
            assert_eq!(client.cached_credential_generation(), Some(1));
            // Renewal was made due during host work. It belongs only to this
            // later explicit operation, never the in-flight continuation.
            let (listed, ()) = pair(client.list_tools(&cx, None), async {
                peer.token("refresh_token", true).await;
                peer.discovery("access-two").await;
                peer.catalog("access-two", "renewed").await;
            })
            .await;
            assert_catalog(listed.unwrap(), "renewed");
            assert_eq!(client.cached_credential_generation(), Some(2));
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn async_mrtr_unadvertised_batch_never_invokes_the_host_or_posts_a_continuation() {
    for allowed in [true, false] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = ManagedHttpClient::new(
                session.clone(),
                roots_builder(&peer, allowed),
                Duration::from_secs(30),
            )
            .unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let called = calls.clone();
            let cancellation = McpRequestCancellation::new();
            let (result, ()) = Box::pin(pair(
                invoke(
                    &mut client,
                    &cx,
                    &cancellation,
                    Instant::now() + Duration::from_secs(30),
                    Verb::Tool,
                    move |_, _| {
                        called.fetch_add(1, Ordering::SeqCst);
                        Box::pin(async { Ok(answers()) })
                    },
                ),
                async {
                    peer.discovery("access-one").await;
                    let first = challenge(&peer, Verb::Tool).await;
                    if allowed {
                        continuation(&peer, Verb::Tool, first).await;
                    }
                },
            ))
            .await;
            assert_eq!(result.is_ok(), allowed);
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(allowed));
            assert_eq!(client.cached_credential_generation(), allowed.then_some(1));
            assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
            peer.no_more(&cx).await;
        });
    }
}

#[test]
fn async_mrtr_constructor_and_ready_poll_cannot_continue_after_authority_loss() {
    for in_poll in [false, true] {
        for cause in 0..4 {
            run(async {
                let cx = Cx::current().unwrap();
                let peer = Peer::new().await;
                let session = peer.login(&cx).await;
                let credential = session.credential(&cx).await.unwrap().credential().clone();
                let mut client = ManagedHttpClient::new(
                    session.clone(),
                    roots_builder(&peer, true),
                    Duration::from_secs(30),
                )
                .unwrap();
                let cancellation = McpRequestCancellation::new();
                let cancelled = cancellation.clone();
                let owner = session.clone();
                let constructions = Arc::new(AtomicUsize::new(0));
                let constructed = constructions.clone();
                let polls = Arc::new(AtomicUsize::new(0));
                let polled = polls.clone();
                let (result, ()) = Box::pin(pair(
                    invoke(
                        &mut client,
                        &cx,
                        &cancellation,
                        Instant::now() + Duration::from_secs(30),
                        Verb::Tool,
                        move |_, _| {
                            constructed.fetch_add(1, Ordering::SeqCst);
                            let stop = {
                                let cancelled = cancelled.clone();
                                let owner = owner.clone();
                                let credential = credential.clone();
                                move || match cause {
                                    0 => {}
                                    1 => {
                                        cancelled.cancel();
                                    }
                                    2 => owner.close(),
                                    _ => credential.revoke(),
                                }
                            };
                            if !in_poll {
                                stop();
                            }
                            let polled = polled.clone();
                            Box::pin(async move {
                                polled.fetch_add(1, Ordering::SeqCst);
                                if in_poll {
                                    stop();
                                }
                                Ok(answers())
                            })
                        },
                    ),
                    async {
                        peer.discovery("access-one").await;
                        let first = challenge(&peer, Verb::Tool).await;
                        if cause == 0 {
                            continuation(&peer, Verb::Tool, first).await;
                        }
                    },
                ))
                .await;
                match (cause, result) {
                    (0, Ok(_))
                    | (1, Err(ManagedHttpClientError::Session(OAuthSessionError::Cancelled)))
                    | (2, Err(ManagedHttpClientError::Session(OAuthSessionError::Closed)))
                    | (3, Err(ManagedHttpClientError::Session(OAuthSessionError::LoginRequired))) =>
                        {}
                    _ => panic!("wrong managed responder authority disposition"),
                }
                assert_eq!(constructions.load(Ordering::SeqCst), 1);
                assert_eq!(
                    polls.load(Ordering::SeqCst),
                    usize::from(in_poll || cause == 0)
                );
                assert_eq!(
                    client.cached_credential_generation(),
                    (cause == 0).then_some(1)
                );
                assert!(!cx.is_cancel_requested());
                if cause <= 1 {
                    assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
                }
                peer.no_more(&cx).await;
            });
        }
    }
}

#[test]
fn async_mrtr_panic_decline_and_wrong_answer_keys_are_redacted_and_never_replayed() {
    for cause in 0..4 {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = ManagedHttpClient::new(
                session.clone(),
                roots_builder(&peer, true),
                Duration::from_secs(30),
            )
            .unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let called = calls.clone();
            let cancellation = McpRequestCancellation::new();
            let (result, ()) = Box::pin(pair(
                invoke(
                    &mut client,
                    &cx,
                    &cancellation,
                    Instant::now() + Duration::from_secs(30),
                    Verb::Tool,
                    move |_, _| {
                        called.fetch_add(1, Ordering::SeqCst);
                        assert_ne!(cause, 0, "private constructor panic payload");
                        Box::pin(async move {
                            yield_once().await;
                            assert_ne!(cause, 1, "private polling panic payload");
                            if cause == 2 {
                                Err(McpError::invalid_request("private host decline payload"))
                            } else {
                                Ok(BTreeMap::from([("other".to_owned(), json!({"roots":[]}))]))
                            }
                        })
                    },
                ),
                async {
                    peer.discovery("access-one").await;
                    challenge(&peer, Verb::Tool).await;
                },
            ))
            .await;
            assert!(result.is_err());
            let diagnostic = format!("{result:?}");
            assert!(!diagnostic.contains("private"));
            if cause <= 1 {
                assert!(matches!(
                    result,
                    Err(ManagedHttpClientError::Request {
                        code: Some(McpErrorCode::InternalError)
                    })
                ));
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(client.cached_credential_generation(), None);
            assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
            peer.no_more(&cx).await;
            // The failed operation is retired, but the shared login remains
            // usable only through a fresh, explicit call and discovery.
            let (next, ()) = pair(client.call_tool(&cx, "lookup", json!({})), async {
                peer.discovery("access-one").await;
                peer.mcp("tools/call", "access-one", complete()).await;
            })
            .await;
            assert!(next.is_ok());
            peer.no_more(&cx).await;
        });
    }
}

struct DropCount(Arc<AtomicUsize>);

impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn async_mrtr_silent_host_is_dropped_at_the_original_deadline() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            roots_builder(&peer, true),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let called = calls.clone();
        let drops = Arc::new(AtomicUsize::new(0));
        let dropped = drops.clone();
        let cancellation = McpRequestCancellation::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (result, ()) = Box::pin(pair(
            invoke(
                &mut client,
                &cx,
                &cancellation,
                deadline,
                Verb::Tool,
                move |_, _| {
                    called.fetch_add(1, Ordering::SeqCst);
                    let retained = DropCount(dropped.clone());
                    Box::pin(async move {
                        let _retained = retained;
                        std::future::pending::<McpResult<MrtrInputResponses>>().await
                    })
                },
            ),
            async {
                challenge(&peer, Verb::Tool).await;
            },
        ))
        .await;
        assert!(matches!(
            result,
            Err(ManagedHttpClientError::Session(OAuthSessionError::TimedOut)
                | ManagedHttpClientError::Request {
                    code: Some(McpErrorCode::InternalError)
                })
        ));
        // Native MRTR reports its wall-clock absolute timeout as InternalError;
        // the enclosing managed timer may win with the typed session timeout.
        // Neither alternative may be an immediate, unrelated local failure.
        assert!(Instant::now() >= deadline);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(client.cached_credential_generation(), None);
        assert!(!cancellation.is_cancel_requested());
        assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
        peer.no_more(&cx).await;
    });
}

#[test]
fn async_mrtr_expired_deadline_and_unbounded_sse_refuse_before_renewal_or_discovery() {
    run(async {
        let cx = Cx::current().unwrap();
        let peer = Peer::new().await;
        let session = peer.login(&cx).await;
        let mut client = ManagedHttpClient::new(
            session.clone(),
            roots_builder(&peer, true),
            Duration::from_secs(30),
        )
        .unwrap();
        warmup(&cx, &peer, &mut client).await;
        force_renewal(&session);
        let calls = Arc::new(AtomicUsize::new(0));
        let called = calls.clone();
        let expired = client
            .call_tool_with_async_mrtr_retry(
                &cx,
                Instant::now() - Duration::from_secs(1),
                "lookup",
                json!({}),
                limits(),
                RESPONSE_BYTES,
                move |_, _| {
                    called.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Ok(answers()) })
                },
            )
            .await;
        assert!(matches!(
            expired,
            Err(ManagedHttpClientError::Session(OAuthSessionError::TimedOut))
        ));
        assert_eq!(client.cached_credential_generation(), None);
        let called = calls.clone();
        let unbounded = client
            .call_tool_with_async_mrtr_retry(
                &cx,
                Instant::now() + Duration::from_secs(30),
                "lookup",
                json!({}),
                crate::sse::SseLimits::new(RESPONSE_BYTES, RESPONSE_BYTES, 4096).unwrap(),
                RESPONSE_BYTES,
                move |_, _| {
                    called.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Ok(answers()) })
                },
            )
            .await;
        assert!(matches!(
            unbounded,
            Err(ManagedHttpClientError::InvalidPolicy)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        peer.no_more(&cx).await;
        let (renewed, ()) = pair(client.list_tools(&cx, None), async {
            peer.token("refresh_token", true).await;
            peer.discovery("access-two").await;
            peer.catalog("access-two", "renewed").await;
        })
        .await;
        assert_catalog(renewed.unwrap(), "renewed");
        peer.no_more(&cx).await;
    });
}

#[test]
fn async_mrtr_continuation_401_is_terminal_without_refresh_or_replay() {
    for rejected in [false, true] {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = ManagedHttpClient::new(
                session.clone(),
                roots_builder(&peer, true),
                Duration::from_secs(30),
            )
            .unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let called = calls.clone();
            let cancellation = McpRequestCancellation::new();
            let (result, ()) = Box::pin(pair(
                invoke(
                    &mut client,
                    &cx,
                    &cancellation,
                    Instant::now() + Duration::from_secs(30),
                    Verb::Tool,
                    move |_, _| {
                        called.fetch_add(1, Ordering::SeqCst);
                        Box::pin(async { Ok(answers()) })
                    },
                ),
                async {
                    peer.discovery("access-one").await;
                    let first = challenge(&peer, Verb::Tool).await;
                    if rejected {
                        let (mut stream, request, _) =
                            peer.mcp_request("tools/call", "access-one").await;
                        assert_ne!(request["id"], first["id"]);
                        assert_eq!(request["params"]["requestState"], "bound-state");
                        assert_eq!(
                            request["params"]["inputResponses"],
                            json!({"roots":{"roots":[]}})
                        );
                        reply(
                            &mut stream,
                            401,
                            json!({"error":"private rejected response"}),
                        )
                        .await;
                    } else {
                        continuation(&peer, Verb::Tool, first).await;
                    }
                },
            ))
            .await;
            assert_eq!(result.is_ok(), !rejected);
            assert!(!format!("{result:?}").contains("private rejected response"));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                client.cached_credential_generation(),
                (!rejected).then_some(1)
            );
            assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
            peer.no_more(&cx).await;
        });
    }
}

#[cfg(feature = "tasks")]
mod task_creation {
    use super::*;
    use crate::FinalToolCallOutcome;
    use fastmcp_protocol::TASKS_EXTENSION;

    async fn discover(peer: &Peer, tasks: bool) {
        let mut result = discovery();
        if tasks {
            result["capabilities"]["extensions"] = json!({TASKS_EXTENSION:{}});
        }
        peer.mcp("server/discover", "access-one", result).await;
    }

    fn accepted() -> Value {
        json!({
            "resultType":"task", "taskId":"created-task", "status":"working",
            "createdAt":"2026-07-28T12:00:00Z", "lastUpdatedAt":"2026-07-28T12:00:00Z",
            "ttlMs":null, "pollIntervalMs":250
        })
    }

    async fn call<A>(
        client: &mut ManagedHttpClient,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        respond: A,
    ) -> Result<FinalToolCallOutcome, ManagedHttpClientError>
    where
        A: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a> + Send,
    {
        client
            .call_tool_final_outcome_with_async_mrtr_retry_with_cancellation(
                cx,
                cancellation,
                deadline,
                "lookup",
                json!({"query":"original"}),
                limits(),
                RESPONSE_BYTES,
                respond,
            )
            .await
    }

    async fn finish(peer: &Peer, first: Value, result: Value, sse: bool) {
        let (mut stream, request, _) = peer.mcp_request("tools/call", "access-one").await;
        assert_ne!(request["id"], first["id"]);
        assert_eq!(request["params"]["requestState"], "bound-state");
        assert_eq!(
            request["params"]["inputResponses"],
            json!({"roots":{"roots":[]}})
        );
        let mut continued = request["params"].clone();
        continued.as_object_mut().unwrap().remove("requestState");
        continued.as_object_mut().unwrap().remove("inputResponses");
        assert_eq!(continued, first["params"]);
        assert_eq!(
            request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]
                [TASKS_EXTENSION],
            json!({})
        );
        assert!(request["params"].get("task").is_none());
        let response = json!({"jsonrpc":"2.0","id":request["id"],"result":result});
        if sse {
            let body = format!("event: message\ndata: {response}\n\n");
            stream.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len(),
            ).as_bytes()).await.unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        } else {
            reply(&mut stream, 200, response).await;
        }
    }

    #[test]
    fn async_mrtr_task_creation_keeps_bilateral_admission_and_original_grant() {
        for sse in [false, true] {
            for creates_task in [false, true] {
                run(async {
                    let cx = Cx::current().unwrap();
                    let peer = Peer::new().await;
                    let session = peer.login(&cx).await;
                    let installed = Arc::new(AtomicUsize::new(0));
                    let invoked = installed.clone();
                    let handlers =
                        ReverseRequestHandlers::new().with_modern_roots_list(move |_, _, _| {
                            invoked.fetch_add(1, Ordering::SeqCst);
                            Box::pin(async {
                                Ok(serde_json::from_value(json!({"roots":[]})).unwrap())
                            })
                        });
                    let mut client = ManagedHttpClient::new(
                        session.clone(),
                        roots_builder(&peer, true).reverse_request_handlers(handlers),
                        Duration::from_secs(30),
                    )
                    .unwrap()
                    .with_tasks();
                    let calls = Arc::new(AtomicUsize::new(0));
                    let called = calls.clone();
                    let owner = session.clone();
                    let cancellation = McpRequestCancellation::new();
                    let (result, ()) = Box::pin(pair(
                        assert_send(call(
                            &mut client,
                            &cx,
                            &cancellation,
                            Instant::now() + Duration::from_secs(30),
                            move |_, input| {
                                called.fetch_add(1, Ordering::SeqCst);
                                force_renewal(&owner);
                                Box::pin(async move {
                                    yield_once().await;
                                    assert_eq!(input.input_requests().unwrap().members().len(), 1);
                                    Ok(answers())
                                })
                            },
                        )),
                        async {
                            discover(&peer, true).await;
                            let first = challenge(&peer, Verb::Tool).await;
                            finish(
                                &peer,
                                first,
                                if creates_task { accepted() } else { complete() },
                                sse,
                            )
                            .await;
                        },
                    ))
                    .await;
                    match result.unwrap() {
                        FinalToolCallOutcome::Task(created) => {
                            assert!(creates_task);
                            assert_eq!(created.task.base().task_id.as_str(), "created-task");
                        }
                        FinalToolCallOutcome::Complete(_) => assert!(!creates_task),
                        FinalToolCallOutcome::InputRequired(_) => {
                            panic!("MRTR stopped before continuation")
                        }
                    }
                    assert_eq!(calls.load(Ordering::SeqCst), 1);
                    assert_eq!(installed.load(Ordering::SeqCst), 0);
                    assert_eq!(client.cached_credential_generation(), Some(1));
                    peer.no_more(&cx).await;
                    // Renewal made due during host input is deferred to this
                    // explicit later operation, never an automatic replay.
                    let (listed, ()) = pair(client.list_tools(&cx, None), async {
                        peer.token("refresh_token", true).await;
                        peer.discovery("access-two").await;
                        peer.catalog("access-two", "renewed").await;
                    })
                    .await;
                    assert_catalog(listed.unwrap(), "renewed");
                    assert_eq!(client.cached_credential_generation(), Some(2));
                    peer.no_more(&cx).await;
                });
            }
        }
    }

    #[test]
    fn async_mrtr_tasks_require_local_remote_and_input_opt_in_before_effects() {
        for missing in 0..3 {
            run(async {
                let cx = Cx::current().unwrap();
                let peer = Peer::new().await;
                let session = peer.login(&cx).await;
                let mut client = ManagedHttpClient::new(
                    session.clone(),
                    roots_builder(&peer, missing != 2),
                    Duration::from_secs(30),
                )
                .unwrap();
                if missing != 0 {
                    client = client.with_tasks();
                } else {
                    force_renewal(&session);
                }
                let calls = Arc::new(AtomicUsize::new(0));
                let called = calls.clone();
                let cancellation = McpRequestCancellation::new();
                let (result, ()) = Box::pin(pair(
                    call(
                        &mut client,
                        &cx,
                        &cancellation,
                        Instant::now() + Duration::from_secs(30),
                        move |_, _| {
                            called.fetch_add(1, Ordering::SeqCst);
                            Box::pin(async { Ok(answers()) })
                        },
                    ),
                    async {
                        if missing != 0 {
                            discover(&peer, missing != 1).await;
                        }
                        if missing == 2 {
                            challenge(&peer, Verb::Tool).await;
                        }
                    },
                ))
                .await;
                assert!(result.is_err());
                if missing == 0 {
                    assert!(matches!(result, Err(ManagedHttpClientError::InvalidPolicy)));
                }
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert_eq!(client.cached_credential_generation(), None);
                peer.no_more(&cx).await;
            });
        }
    }

    #[test]
    fn async_mrtr_task_creation_cannot_continue_after_callback_authority_loss() {
        for in_poll in [false, true] {
            for cause in 0..3 {
                run(async {
                    let cx = Cx::current().unwrap();
                    let peer = Peer::new().await;
                    let session = peer.login(&cx).await;
                    let credential = session.credential(&cx).await.unwrap().credential().clone();
                    let mut client = ManagedHttpClient::new(
                        session.clone(),
                        roots_builder(&peer, true),
                        Duration::from_secs(30),
                    )
                    .unwrap()
                    .with_tasks();
                    let cancellation = McpRequestCancellation::new();
                    let cancelled = cancellation.clone();
                    let owner = session.clone();
                    let polls = Arc::new(AtomicUsize::new(0));
                    let polled = polls.clone();
                    let (result, ()) = Box::pin(pair(
                        call(
                            &mut client,
                            &cx,
                            &cancellation,
                            Instant::now() + Duration::from_secs(30),
                            move |_, _| {
                                let cancelled = cancelled.clone();
                                let owner = owner.clone();
                                let credential = credential.clone();
                                let stop = move || match cause {
                                    0 => {
                                        cancelled.cancel();
                                    }
                                    1 => owner.close(),
                                    _ => credential.revoke(),
                                };
                                if !in_poll {
                                    stop();
                                }
                                let polled = polled.clone();
                                Box::pin(async move {
                                    polled.fetch_add(1, Ordering::SeqCst);
                                    if in_poll {
                                        stop();
                                    }
                                    Ok(answers())
                                })
                            },
                        ),
                        async {
                            discover(&peer, true).await;
                            challenge(&peer, Verb::Tool).await;
                        },
                    ))
                    .await;
                    match (cause, result) {
                        (0, Err(ManagedHttpClientError::Session(OAuthSessionError::Cancelled)))
                        | (1, Err(ManagedHttpClientError::Session(OAuthSessionError::Closed)))
                        | (
                            2,
                            Err(ManagedHttpClientError::Session(OAuthSessionError::LoginRequired)),
                        ) => {}
                        _ => panic!("wrong managed Task creation authority disposition"),
                    }
                    assert_eq!(polls.load(Ordering::SeqCst), usize::from(in_poll));
                    assert_eq!(client.cached_credential_generation(), None);
                    assert!(!cx.is_cancel_requested());
                    peer.no_more(&cx).await;
                });
            }
        }
    }

    #[test]
    fn async_mrtr_task_creation_redacts_panics_and_does_not_replay_failed_input() {
        for cause in 0..4 {
            run(async {
                let cx = Cx::current().unwrap();
                let peer = Peer::new().await;
                let session = peer.login(&cx).await;
                let mut client = ManagedHttpClient::new(
                    session.clone(),
                    roots_builder(&peer, true),
                    Duration::from_secs(30),
                )
                .unwrap()
                .with_tasks();
                let cancellation = McpRequestCancellation::new();
                let calls = Arc::new(AtomicUsize::new(0));
                let called = calls.clone();
                let (result, ()) = Box::pin(pair(
                    call(
                        &mut client,
                        &cx,
                        &cancellation,
                        Instant::now() + Duration::from_secs(30),
                        move |_, _| {
                            called.fetch_add(1, Ordering::SeqCst);
                            assert_ne!(cause, 0, "private Task responder constructor panic");
                            Box::pin(async move {
                                yield_once().await;
                                assert_ne!(cause, 1, "private Task responder polling panic");
                                if cause == 2 {
                                    Err(McpError::invalid_request("private Task responder refusal"))
                                } else {
                                    Ok(BTreeMap::from([("wrong".to_owned(), json!({"roots":[]}))]))
                                }
                            })
                        },
                    ),
                    async {
                        discover(&peer, true).await;
                        challenge(&peer, Verb::Tool).await;
                    },
                ))
                .await;
                assert!(result.is_err());
                assert!(!format!("{result:?}").contains("private"));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                assert_eq!(client.cached_credential_generation(), None);
                assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
                peer.no_more(&cx).await;
            });
        }
    }

    #[test]
    fn async_mrtr_task_creation_drops_pending_input_at_its_original_deadline() {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = ManagedHttpClient::new(
                session.clone(),
                roots_builder(&peer, true),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_tasks();
            let (discovery, ()) = pair(client.server_discovery(&cx), discover(&peer, true)).await;
            discovery.unwrap();
            let cancellation = McpRequestCancellation::new();
            let drops = Arc::new(AtomicUsize::new(0));
            let dropped = drops.clone();
            let deadline = Instant::now() + Duration::from_secs(2);
            let (result, ()) = Box::pin(pair(
                call(&mut client, &cx, &cancellation, deadline, move |_, _| {
                    let retained = DropCount(dropped.clone());
                    Box::pin(async move {
                        let _retained = retained;
                        std::future::pending::<McpResult<MrtrInputResponses>>().await
                    })
                }),
                async {
                    challenge(&peer, Verb::Tool).await;
                },
            ))
            .await;
            assert!(result.is_err());
            assert!(Instant::now() >= deadline);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(client.cached_credential_generation(), None);
            assert!(!cancellation.is_cancel_requested());
            peer.no_more(&cx).await;
        });
    }

    #[test]
    fn async_mrtr_task_creation_never_replays_a_rejected_or_uncertain_continuation() {
        for reject in [false, true] {
            run(async {
                let cx = Cx::current().unwrap();
                let peer = Peer::new().await;
                let session = peer.login(&cx).await;
                let mut client = ManagedHttpClient::new(
                    session.clone(),
                    roots_builder(&peer, true),
                    Duration::from_secs(30),
                )
                .unwrap()
                .with_tasks();
                let calls = Arc::new(AtomicUsize::new(0));
                let called = calls.clone();
                let cancellation = McpRequestCancellation::new();
                let (result, ()) = Box::pin(pair(
                    call(
                        &mut client,
                        &cx,
                        &cancellation,
                        Instant::now() + Duration::from_secs(30),
                        move |_, _| {
                            called.fetch_add(1, Ordering::SeqCst);
                            Box::pin(async { Ok(answers()) })
                        },
                    ),
                    async {
                        discover(&peer, true).await;
                        let first = challenge(&peer, Verb::Tool).await;
                        let (mut stream, request, _) =
                            peer.mcp_request("tools/call", "access-one").await;
                        assert_ne!(request["id"], first["id"]);
                        assert_eq!(request["params"]["requestState"], "bound-state");
                        assert_eq!(
                            request["params"]["inputResponses"],
                            json!({"roots":{"roots":[]}})
                        );
                        if reject {
                            reply(&mut stream, 401, json!({"error":"private rejection"})).await;
                        }
                        // Otherwise the continuation was received, but its
                        // outcome is lost. Dropping TLS must not replay it.
                    },
                ))
                .await;
                assert!(result.is_err());
                assert!(!format!("{result:?}").contains("private"));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                assert_eq!(client.cached_credential_generation(), None);
                assert_eq!(session.credential(&cx).await.unwrap().generation(), 1);
                peer.no_more(&cx).await;
            });
        }
    }

    #[test]
    fn async_mrtr_task_creation_admits_deadline_and_limits_before_credential_acquisition() {
        run(async {
            let cx = Cx::current().unwrap();
            let peer = Peer::new().await;
            let session = peer.login(&cx).await;
            let mut client = ManagedHttpClient::new(
                session.clone(),
                roots_builder(&peer, true),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_tasks();
            force_renewal(&session);
            let expired = client
                .call_tool_final_outcome_with_async_mrtr_retry(
                    &cx,
                    Instant::now() - Duration::from_secs(1),
                    "lookup",
                    json!({}),
                    limits(),
                    RESPONSE_BYTES,
                    |_, _| panic!("expired creation must not invoke the responder"),
                )
                .await;
            assert!(matches!(
                expired,
                Err(ManagedHttpClientError::Session(OAuthSessionError::TimedOut)),
            ));
            let unbounded = client
                .call_tool_final_outcome_with_async_mrtr_retry(
                    &cx,
                    Instant::now() + Duration::from_secs(30),
                    "lookup",
                    json!({}),
                    crate::sse::SseLimits::new(RESPONSE_BYTES, RESPONSE_BYTES, 4096).unwrap(),
                    RESPONSE_BYTES,
                    |_, _| panic!("unbounded creation must not invoke the responder"),
                )
                .await;
            assert!(matches!(
                unbounded,
                Err(ManagedHttpClientError::InvalidPolicy)
            ));
            assert_eq!(client.cached_credential_generation(), None);
            peer.no_more(&cx).await;
        });
    }
}
