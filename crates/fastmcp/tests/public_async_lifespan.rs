//! Public asynchronous lifespan hooks run inside the caller's native runtime.

#![recursion_limit = "512"]
#![forbid(unsafe_code)]

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use asupersync::runtime::RuntimeBuilder;
use fastmcp_rust::memory::create_memory_transport_pair_with_capacity;
use fastmcp_rust::{ClientCapabilities, ClientInfo, Cx, McpError, modern};

#[derive(Default)]
struct Hooks {
    startup_entered: AtomicUsize,
    startup_release: AtomicBool,
    shutdown_entered: AtomicUsize,
    shutdown_release: AtomicBool,
    shutdown_completed: AtomicUsize,
}

async fn wait_for(cx: &Cx, condition: impl Fn() -> bool) {
    while !condition() {
        cx.checkpoint().expect("test caller must remain live");
        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
    }
}

async fn assert_pending<F: Future>(mut future: Pin<&mut F>) {
    assert!(
        poll_fn(|task| Poll::Ready(future.as_mut().poll(task)))
            .await
            .is_pending()
    );
}

fn run_lifespan(startup_fails: bool) {
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        assert!(cx.blocking_pool_handle().is_none());
        asupersync::time::timeout(cx.now(), Duration::from_secs(8), async {
            let hooks = Arc::new(Hooks::default());
            let startup_hooks = Arc::clone(&hooks);
            let shutdown_hooks = Arc::clone(&hooks);
            let server = modern::ServerBuilder::new("public-async-lifespan", "1")
                .on_startup_async(move |hook_cx| async move {
                    assert!(hook_cx.blocking_pool_handle().is_none());
                    assert!(hook_cx.timer_driver().is_some());
                    assert_eq!(
                        startup_hooks.startup_entered.fetch_add(1, Ordering::AcqRel),
                        0
                    );
                    wait_for(&hook_cx, || {
                        startup_hooks.startup_release.load(Ordering::Acquire)
                    })
                    .await;
                    if startup_fails {
                        Err(McpError::internal_error("deliberate startup failure"))
                    } else {
                        Ok(())
                    }
                })
                .on_shutdown_async(move |hook_cx| async move {
                    assert!(hook_cx.blocking_pool_handle().is_none());
                    assert!(hook_cx.timer_driver().is_some());
                    assert_eq!(
                        shutdown_hooks
                            .shutdown_entered
                            .fetch_add(1, Ordering::AcqRel),
                        0
                    );
                    wait_for(&hook_cx, || {
                        shutdown_hooks.shutdown_release.load(Ordering::Acquire)
                    })
                    .await;
                    shutdown_hooks
                        .shutdown_completed
                        .fetch_add(1, Ordering::Release);
                    Ok(())
                })
                .build();
            let (transport, server_transport) = create_memory_transport_pair_with_capacity(1);
            let mut serving = cx
                .spawn(move |serve_cx| async move {
                    server.serve_memory(&serve_cx, server_transport).await
                })
                .unwrap();

            wait_for(&cx, || hooks.startup_entered.load(Ordering::Acquire) == 1).await;
            let mut connecting = Box::pin(modern::MemoryClient::connect(
                &cx,
                transport,
                ClientInfo {
                    name: "lifespan-client".to_owned(),
                    version: "1".to_owned(),
                },
                ClientCapabilities::default(),
            ));
            assert_pending(connecting.as_mut()).await;
            let mut sibling = cx
                .spawn(|sibling_cx| async move {
                    asupersync::time::sleep(sibling_cx.now(), Duration::from_millis(2)).await;
                    sibling_cx.checkpoint().unwrap();
                })
                .unwrap();
            sibling.join(&cx).await.unwrap();
            // An awaited startup hook yields to siblings without admitting discovery.
            assert_pending(connecting.as_mut()).await;
            assert_eq!(hooks.shutdown_entered.load(Ordering::Acquire), 0);
            hooks.startup_release.store(true, Ordering::Release);

            if !startup_fails {
                let mut client = connecting.as_mut().await.unwrap();
                assert!(
                    client
                        .server_discovery()
                        .supported_versions()
                        .iter()
                        .any(|version| version == modern::PROTOCOL_VERSION)
                );
                assert_eq!(hooks.shutdown_entered.load(Ordering::Acquire), 0);
                client.close(&cx).unwrap();
            }

            wait_for(&cx, || hooks.shutdown_entered.load(Ordering::Acquire) == 1).await;
            let mut joined = Box::pin(serving.join(&cx));
            assert_pending(joined.as_mut()).await;
            asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
            assert_eq!(hooks.shutdown_completed.load(Ordering::Acquire), 0);
            assert_pending(joined.as_mut()).await;
            // Neither ordinary shutdown nor partial startup failure may abandon cleanup.
            hooks.shutdown_release.store(true, Ordering::Release);
            let result = joined.await.unwrap();
            if startup_fails {
                assert!(
                    result
                        .unwrap_err()
                        .message
                        .contains("deliberate startup failure")
                );
                assert!(connecting.await.is_err());
            } else {
                result.unwrap();
            }
            assert_eq!(hooks.startup_entered.load(Ordering::Acquire), 1);
            assert_eq!(hooks.shutdown_entered.load(Ordering::Acquire), 1);
            assert_eq!(hooks.shutdown_completed.load(Ordering::Acquire), 1);
            assert!(cx.checkpoint().is_ok());
        })
        .await
        .expect("native startup and cleanup must settle on the caller runtime");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn async_lifespan_gates_real_discovery_and_retains_pending_cleanup() {
    run_lifespan(false);
}

#[test]
fn failed_async_startup_finishes_partial_initialization_cleanup_before_returning() {
    run_lifespan(true);
}

mod mounted {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use fastmcp_rust::{
        BoxFuture, Content, DuplicateBehavior, FinalToolOutcome, JsonValue, McpContext,
        McpOutcome, McpRequestCancellation, McpResult, Outcome, Prompt, PromptHandler,
        PromptMessage, Resource, ResourceContent, ResourceHandler, Role, Tool,
        ToolExecutionMode, ToolHandler, json,
    };

    struct Component {
        name: &'static str,
        events: Arc<Mutex<Vec<String>>>,
        started: AtomicBool,
        start_release: AtomicBool,
        ready: AtomicBool,
        stopping: AtomicBool,
        stop_release: AtomicBool,
        calls: AtomicUsize,
    }

    impl Component {
        fn new(name: &'static str, events: &Arc<Mutex<Vec<String>>>) -> Arc<Self> {
            Arc::new(Self {
                name,
                events: Arc::clone(events),
                started: AtomicBool::new(false),
                start_release: AtomicBool::new(true),
                ready: AtomicBool::new(false),
                stopping: AtomicBool::new(false),
                stop_release: AtomicBool::new(true),
                calls: AtomicUsize::new(0),
            })
        }

        fn start(&self) {
            assert!(!self.started.swap(true, Ordering::AcqRel));
            self.events
                .lock()
                .unwrap()
                .push(format!("start:{}", self.name));
        }

        fn stop(&self) {
            assert!(self.started.load(Ordering::Acquire));
            assert!(!self.stopping.swap(true, Ordering::AcqRel));
            self.events
                .lock()
                .unwrap()
                .push(format!("stop:{}", self.name));
        }
    }

    struct Probe(Arc<Component>);

    impl ToolHandler for Probe {
        fn definition(&self) -> Tool {
            serde_json::from_value(json!({
                "name": "ready", "inputSchema": {"type": "object"}
            }))
            .unwrap()
        }

        fn execution_mode(&self) -> ToolExecutionMode {
            ToolExecutionMode::Async
        }

        fn call(&self, cx: &McpContext, _: JsonValue) -> McpResult<Vec<Content>> {
            cx.checkpoint()?;
            if !self.0.ready.load(Ordering::Acquire) {
                return Err(McpError::internal_error(
                    "mounted service is not initialized",
                ));
            }
            self.0.calls.fetch_add(1, Ordering::AcqRel);
            Ok(vec![Content::text(self.0.name)])
        }

        fn call_final_outcome_async<'a>(
            &'a self,
            cx: &'a McpContext,
            arguments: JsonValue,
        ) -> BoxFuture<'a, McpOutcome<FinalToolOutcome>> {
            Box::pin(async move {
                assert!(cx.cx().blocking_pool_handle().is_none());
                asupersync::runtime::yield_now().await;
                match self.call_final_outcome(cx, arguments) {
                    Ok(result) => Outcome::Ok(result),
                    Err(error) => Outcome::Err(error),
                }
            })
        }
    }

    impl ResourceHandler for Probe {
        fn definition(&self) -> Resource {
            serde_json::from_value(json!({
                "name": "ready", "uri": format!("lifecycle://{}", self.0.name)
            }))
            .unwrap()
        }

        fn read(&self, _: &McpContext) -> McpResult<Vec<ResourceContent>> {
            Ok(vec![ResourceContent {
                uri: format!("lifecycle://{}", self.0.name),
                mime_type: Some("text/plain".to_owned()),
                text: Some(self.0.name.to_owned()),
                blob: None,
            }])
        }
    }

    impl PromptHandler for Probe {
        fn definition(&self) -> Prompt {
            serde_json::from_value(json!({"name": "ready", "arguments": []})).unwrap()
        }

        fn get(&self, _: &McpContext, _: HashMap<String, String>) -> McpResult<Vec<PromptMessage>> {
            Ok(vec![PromptMessage {
                role: Role::User,
                content: Content::text(self.0.name),
            }])
        }
    }

    fn component(state: &Arc<Component>) -> modern::ServerBuilder {
        let start = Arc::clone(state);
        let stop = Arc::clone(state);
        modern::ServerBuilder::new(state.name, "1")
            .tool(Probe(Arc::clone(state)))
            .resource(Probe(Arc::clone(state)))
            .prompt(Probe(Arc::clone(state)))
            .on_startup_async(move |cx| async move {
                assert!(cx.blocking_pool_handle().is_none());
                start.start();
                wait_for(&cx, || start.start_release.load(Ordering::Acquire)).await;
                start.ready.store(true, Ordering::Release);
                Ok(())
            })
            .on_shutdown_async(move |cx| async move {
                assert!(cx.blocking_pool_handle().is_none());
                stop.stop();
                wait_for(&cx, || stop.stop_release.load(Ordering::Acquire)).await;
                stop.ready.store(false, Ordering::Release);
                Ok(())
            })
    }

    fn run<F: Future<Output = ()>>(test: impl FnOnce(Cx) -> F) {
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(0, 0)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            asupersync::time::timeout(cx.now(), Duration::from_secs(8), test(cx))
                .await
                .expect("mounted lifespan must settle on the caller runtime");
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    fn assert_events(events: &Mutex<Vec<String>>, expected: &[&str]) {
        let events = events.lock().unwrap();
        assert_eq!(
            events.iter().map(String::as_str).collect::<Vec<_>>(),
            expected
        );
    }

    fn client_info() -> ClientInfo {
        ClientInfo {
            name: "mounted-lifespan-client".to_owned(),
            version: "1".to_owned(),
        }
    }

    async fn call_ready(cx: &Cx, client: &mut modern::MemoryClient, name: &str, expected: &str) {
        let result = client
            .call_tool(cx, &McpRequestCancellation::new(), name, json!({}))
            .await
            .expect("mounted tool must observe its initialized component");
        let wire: JsonValue = serde_json::from_str(&result.encode().unwrap()).unwrap();
        assert_eq!(wire["resultType"], "complete");
        assert_eq!(wire["content"][0]["text"], expected);
        assert_ne!(wire["isError"], true);
    }

    #[test]
    fn every_modern_mount_variant_preserves_child_startup_and_reverse_cleanup() {
        for variant in ["all", "tools", "resources", "prompts"] {
            run(|cx| async move {
                let events = Arc::new(Mutex::new(Vec::new()));
                let parent = Component::new("parent", &events);
                let child = Component::new("child", &events);
                let child_server = component(&child).build();
                let builder = match variant {
                    "all" => component(&parent).mount(child_server, Some("child")),
                    "tools" => component(&parent).mount_tools(child_server, Some("child")),
                    "resources" => component(&parent).mount_resources(child_server, None),
                    "prompts" => component(&parent).mount_prompts(child_server, Some("child")),
                    _ => unreachable!(),
                };
                // Parent hook registration after mounting must not overwrite a child.
                let parent_start = Arc::clone(&parent);
                let server = builder
                    .on_startup(move || {
                        parent_start.start();
                        parent_start.ready.store(true, Ordering::Release);
                        Ok::<(), McpError>(())
                    })
                    .build();
                let (transport, server_transport) = create_memory_transport_pair_with_capacity(1);
                let mut serving = cx
                    .spawn(move |owned| async move {
                        server.serve_memory(&owned, server_transport).await
                    })
                    .unwrap();
                let mut client = modern::MemoryClient::connect(
                    &cx,
                    transport,
                    client_info(),
                    ClientCapabilities::default(),
                )
                .await
                .unwrap();
                assert!(child.ready.load(Ordering::Acquire));
                assert_events(&events, &["start:parent", "start:child"]);
                call_ready(&cx, &mut client, "ready", "parent").await;
                if matches!(variant, "all" | "tools") {
                    call_ready(&cx, &mut client, "child/ready", "child").await;
                    assert_eq!(child.calls.load(Ordering::Acquire), 1);
                } else {
                    let (method, field, key, expected) = if variant == "resources" {
                        ("resources/list", "resources", "uri", "lifecycle://child")
                    } else {
                        ("prompts/list", "prompts", "name", "child/ready")
                    };
                    let result = client
                        .request_core(&cx, &McpRequestCancellation::new(), method, json!({}))
                        .await
                        .unwrap();
                    let wire: JsonValue = serde_json::from_str(&result.encode().unwrap()).unwrap();
                    assert!(
                        wire[field]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|entry| entry[key] == expected)
                    );
                }
                client.close(&cx).unwrap();
                serving.join(&cx).await.unwrap().unwrap();
                assert!(!parent.ready.load(Ordering::Acquire));
                assert!(!child.ready.load(Ordering::Acquire));
                assert_events(
                    &events,
                    &["start:parent", "start:child", "stop:child", "stop:parent"],
                );
            });
        }
    }

    #[test]
    fn nested_mounts_wait_for_leaf_initialization_and_unwind_in_reverse_order() {
        run(|cx| async move {
            let events = Arc::new(Mutex::new(Vec::new()));
            let parent = Component::new("parent", &events);
            let branch = Component::new("branch", &events);
            let leaf = Component::new("leaf", &events);
            leaf.start_release.store(false, Ordering::Release);
            let branch_server = component(&branch)
                .mount(component(&leaf).build(), Some("leaf"))
                .build();
            let server = component(&parent)
                .mount(branch_server, Some("branch"))
                .build();
            let (transport, server_transport) = create_memory_transport_pair_with_capacity(1);
            let mut serving = cx
                .spawn(
                    move |owned| async move { server.serve_memory(&owned, server_transport).await },
                )
                .unwrap();
            wait_for(&cx, || leaf.started.load(Ordering::Acquire)).await;
            let mut connecting = Box::pin(modern::MemoryClient::connect(
                &cx,
                transport,
                client_info(),
                ClientCapabilities::default(),
            ));
            assert_pending(connecting.as_mut()).await;
            assert_eq!(leaf.calls.load(Ordering::Acquire), 0);
            leaf.start_release.store(true, Ordering::Release);
            let mut client = connecting.await.unwrap();
            call_ready(&cx, &mut client, "branch/leaf/ready", "leaf").await;
            client.close(&cx).unwrap();
            serving.join(&cx).await.unwrap().unwrap();
            assert_events(
                &events,
                &[
                    "start:parent",
                    "start:branch",
                    "start:leaf",
                    "stop:leaf",
                    "stop:branch",
                    "stop:parent",
                ],
            );
        });
    }

    #[test]
    fn failed_mounted_startup_cleans_entered_components_before_returning() {
        run(|cx| async move {
            let events = Arc::new(Mutex::new(Vec::new()));
            let parent = Component::new("parent", &events);
            let first = Component::new("first", &events);
            let failing = Component::new("failing", &events);
            let untouched = Component::new("untouched", &events);
            failing.stop_release.store(false, Ordering::Release);
            let fail_start = Arc::clone(&failing);
            let failing_server = component(&failing)
                .on_startup_async(move |_| async move {
                    fail_start.start();
                    fail_start.ready.store(true, Ordering::Release);
                    Err(McpError::internal_error("planted mounted startup failure"))
                })
                .build();
            let server = component(&parent)
                .mount(component(&first).build(), Some("first"))
                .mount(failing_server, Some("failing"))
                .mount(component(&untouched).build(), Some("untouched"))
                .build();
            let (transport, server_transport) = create_memory_transport_pair_with_capacity(1);
            let mut serving = cx
                .spawn(
                    move |owned| async move { server.serve_memory(&owned, server_transport).await },
                )
                .unwrap();
            wait_for(&cx, || failing.stopping.load(Ordering::Acquire)).await;
            let mut connecting = Box::pin(modern::MemoryClient::connect(
                &cx,
                transport,
                client_info(),
                ClientCapabilities::default(),
            ));
            assert_pending(connecting.as_mut()).await;
            assert!(!serving.is_finished());
            assert!(!untouched.started.load(Ordering::Acquire));
            assert_eq!(first.calls.load(Ordering::Acquire), 0);
            failing.stop_release.store(true, Ordering::Release);
            assert!(serving.join(&cx).await.unwrap().is_err());
            assert!(connecting.await.is_err());
            assert!(!parent.ready.load(Ordering::Acquire));
            assert!(!first.ready.load(Ordering::Acquire));
            assert!(!failing.ready.load(Ordering::Acquire));
            assert!(!untouched.stopping.load(Ordering::Acquire));
            assert_events(
                &events,
                &[
                    "start:parent",
                    "start:first",
                    "start:failing",
                    "stop:failing",
                    "stop:first",
                    "stop:parent",
                ],
            );
            assert!(cx.checkpoint().is_ok());
        });
    }

    #[test]
    fn mounted_shutdown_failure_or_panic_does_not_skip_other_cleanup() {
        for panic_in_shutdown in [false, true] {
            run(|cx| async move {
                let events = Arc::new(Mutex::new(Vec::new()));
                let parent = Component::new("parent", &events);
                let first = Component::new("first", &events);
                let failing = Component::new("failing", &events);
                let fail_stop = Arc::clone(&failing);
                let failing_server = component(&failing)
                    .on_shutdown_async(move |_| async move {
                        fail_stop.stop();
                        fail_stop.ready.store(false, Ordering::Release);
                        assert!(!panic_in_shutdown, "planted mounted shutdown panic");
                        Err(McpError::internal_error("planted mounted shutdown failure"))
                    })
                    .build();
                let server = component(&parent)
                    .mount(component(&first).build(), Some("first"))
                    .mount(failing_server, Some("failing"))
                    .build();
                let (transport, server_transport) = create_memory_transport_pair_with_capacity(1);
                let mut serving = cx
                    .spawn(move |owned| async move {
                        server.serve_memory(&owned, server_transport).await
                    })
                    .unwrap();
                let mut client = modern::MemoryClient::connect(
                    &cx,
                    transport,
                    client_info(),
                    ClientCapabilities::default(),
                )
                .await
                .unwrap();
                call_ready(&cx, &mut client, "first/ready", "first").await;
                client.close(&cx).unwrap();
                assert!(serving.join(&cx).await.unwrap().is_err());
                assert!(!parent.ready.load(Ordering::Acquire));
                assert!(!first.ready.load(Ordering::Acquire));
                assert!(!failing.ready.load(Ordering::Acquire));
                assert_events(
                    &events,
                    &[
                        "start:parent",
                        "start:first",
                        "start:failing",
                        "stop:failing",
                        "stop:first",
                        "stop:parent",
                    ],
                );
            });
        }
    }

    #[test]
    fn ignored_or_rejected_mounts_never_activate_unimported_lifespans() {
        run(|cx| async move {
            let events = Arc::new(Mutex::new(Vec::new()));
            let parent = Component::new("parent", &events);
            let ignored = Component::new("ignored", &events);
            let rejected = Component::new("rejected", &events);
            let rejected_builder = component(&parent)
                .on_duplicate(DuplicateBehavior::Error)
                .mount_tools(component(&rejected).build(), None);
            assert!(rejected_builder.try_build().is_err());
            assert!(!parent.started.load(Ordering::Acquire));
            assert!(!rejected.started.load(Ordering::Acquire));
            let server = component(&parent)
                .on_duplicate(DuplicateBehavior::Ignore)
                .mount_tools(component(&ignored).build(), None)
                .build();
            let (transport, server_transport) = create_memory_transport_pair_with_capacity(1);
            let mut serving = cx
                .spawn(
                    move |owned| async move { server.serve_memory(&owned, server_transport).await },
                )
                .unwrap();
            let mut client = modern::MemoryClient::connect(
                &cx,
                transport,
                client_info(),
                ClientCapabilities::default(),
            )
            .await
            .unwrap();
            call_ready(&cx, &mut client, "ready", "parent").await;
            client.close(&cx).unwrap();
            serving.join(&cx).await.unwrap().unwrap();
            assert!(!ignored.started.load(Ordering::Acquire));
            assert!(!ignored.stopping.load(Ordering::Acquire));
            assert!(!rejected.stopping.load(Ordering::Acquire));
            assert_events(&events, &["start:parent", "stop:parent"]);
        });
    }
}
