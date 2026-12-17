//! The actual CLI observes an idle legacy peer without issuing application RPCs.

use super::*;

#[derive(Clone, Copy, Debug)]
enum Mode {
    Events,
    MissingCapability,
    InvalidAcknowledgement,
    InvalidNotification,
    Silent,
}

fn peer(
    mode: Mode,
    auto: bool,
    resource_uri: String,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    let (ready, address) = mpsc::sync_channel(1);
    let task = std::thread::spawn(move || {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = asupersync::Cx::current().unwrap();
            let listener = fastmcp_transport::websocket::WebSocketListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            ready.send(listener.local_addr().unwrap()).unwrap();
            asupersync::time::timeout(cx.now(), Duration::from_secs(10), async {
                let upgrade = listener.accept(&cx).await.unwrap();
                let mut transport = upgrade.into_admission().unwrap().complete(&cx).await.unwrap();
                let mut methods = Vec::new();
                if auto {
                    let fastmcp_protocol::JsonRpcMessage::Request(discover) =
                        transport.recv(&cx).await.unwrap()
                    else {
                        panic!("Auto watch must discover first");
                    };
                    assert_eq!(discover.method, "server/discover");
                    methods.push(discover.method);
                    transport
                        .send(
                            &cx,
                            &serde_json::from_value(json!({
                                "jsonrpc": "2.0", "id": discover.id,
                                "error": {"code": -32601, "message": "unknown method"}
                            })).unwrap(),
                        )
                        .await
                        .unwrap();
                    assert!(matches!(
                        transport.recv(&cx).await,
                        Err(fastmcp_transport::TransportError::Closed)
                    ));
                    methods.push("probe-close".to_owned());
                    let upgrade = listener.accept(&cx).await.unwrap();
                    transport = upgrade.into_admission().unwrap().complete(&cx).await.unwrap();
                }
                let fastmcp_protocol::JsonRpcMessage::Request(initialize) =
                    transport.recv(&cx).await.unwrap()
                else {
                    panic!("legacy watch must initialize");
                };
                assert_eq!(initialize.method, "initialize");
                assert_eq!(initialize.params.as_ref().unwrap()["protocolVersion"], "2024-11-05");
                methods.push(initialize.method);
                transport
                    .send(
                        &cx,
                        &serde_json::from_value(json!({
                            "jsonrpc": "2.0", "id": initialize.id,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "serverInfo": {"name": "legacy-watch-peer", "version": "1"},
                                "capabilities": {
                                    "tools": {"listChanged": !matches!(mode, Mode::MissingCapability)},
                                    "resources": {"listChanged": true, "subscribe": true},
                                    "prompts": {"listChanged": true},
                                    "logging": {}
                                }
                            }
                        })).unwrap(),
                    )
                    .await
                    .unwrap();
                let fastmcp_protocol::JsonRpcMessage::Request(initialized) =
                    transport.recv(&cx).await.unwrap()
                else {
                    panic!("legacy watch must complete initialization");
                };
                assert_eq!(initialized.method, "notifications/initialized");
                assert!(initialized.id.is_none());
                methods.push(initialized.method);

                if !matches!(mode, Mode::MissingCapability) {
                    let fastmcp_protocol::JsonRpcMessage::Request(subscribe) =
                        transport.recv(&cx).await.unwrap()
                    else {
                        panic!("resource watch requires a subscription control");
                    };
                    assert_eq!(subscribe.method, "resources/subscribe");
                    assert_eq!(subscribe.params.as_ref().unwrap()["uri"], resource_uri);
                    if let Some(metadata) = subscribe.params.as_ref().unwrap().get("_meta") {
                        assert!(metadata.get("io.modelcontextprotocol/protocolVersion").is_none());
                        assert!(metadata.get("io.modelcontextprotocol/clientCapabilities").is_none());
                    }
                    methods.push(subscribe.method);
                    transport
                        .send(
                            &cx,
                            &serde_json::from_value(json!({
                                "jsonrpc": "2.0", "id": subscribe.id,
                                "result": if matches!(mode, Mode::InvalidAcknowledgement) {
                                    json!({"accepted": true})
                                } else {
                                    json!({})
                                }
                            })).unwrap(),
                        )
                        .await
                        .unwrap();
                    if matches!(mode, Mode::Events) {
                        for _ in 0..96 {
                            transport
                                .send(
                                    &cx,
                                    &serde_json::from_value(json!({
                                        "jsonrpc": "2.0", "method": "notifications/message",
                                        "params": {"level": "info", "data": "unselected-watch-secret"}
                                    })).unwrap(),
                                )
                                .await
                                .unwrap();
                        }
                        for notification in [
                            json!({
                                "jsonrpc": "2.0", "method": "notifications/prompts/list_changed",
                                "params": {}
                            }),
                            json!({
                                "jsonrpc": "2.0", "method": "notifications/resources/updated",
                                "params": {"uri": format!("{resource_uri}-foreign")}
                            }),
                            json!({
                                "jsonrpc": "2.0", "method": "notifications/tools/list_changed",
                                "params": {}
                            }),
                            json!({
                                "jsonrpc": "2.0", "method": "notifications/resources/updated",
                                "params": {"uri": resource_uri, "_meta": {"legacyWatchCanary": "selected-legacy"}}
                            }),
                        ] {
                            transport.send(&cx, &serde_json::from_value(notification).unwrap())
                                .await.unwrap();
                        }
                    } else if matches!(mode, Mode::InvalidNotification) {
                        transport
                            .send(
                                &cx,
                                &serde_json::from_value(json!({
                                    "jsonrpc": "2.0", "method": "notifications/resources/updated",
                                    "params": {"uri": resource_uri, "_meta": {
                                        "io.modelcontextprotocol/subscriptionId": "foreign-modern-owner",
                                        "secret": "unselected-watch-secret"
                                    }}
                                })).unwrap(),
                            )
                            .await
                            .unwrap();
                    }
                }
                match transport.recv(&cx).await {
                    Err(fastmcp_transport::TransportError::Closed) => {}
                    other => panic!("idle legacy watch must only close after setup, got {other:?}"),
                }
                methods.push("close".to_owned());
                methods
            })
            .await
            .expect("legacy watch must close within its bounded lifetime")
        })
    });
    let address = address.recv_timeout(Duration::from_secs(5)).unwrap();
    (format!("ws://{address}/mcp"), task)
}

fn run(
    endpoint: &str,
    uri: &str,
    policy: &str,
    timeout: u64,
    json_output: bool,
    extra_uri: bool,
) -> Output {
    let mut command = Command::new(get_binary_path());
    command
        .args([
            "watch",
            "--tools",
            "--resource",
            uri,
            "--websocket-url",
            endpoint,
        ])
        .args([
            "--protocol-policy",
            policy,
            "--max-events",
            "2",
            "--timeout",
        ])
        .arg(timeout.to_string())
        .env("FASTMCP_CHECK_FOR_UPDATES", "0");
    if json_output {
        command.arg("--json");
    }
    if extra_uri {
        command.args(["--resource", "test://catalog/second"]);
    }
    run_with_deadline(command, Duration::from_secs(12)).expect("bounded legacy watch command")
}

#[test]
fn legacy_websocket_watch_streams_idle_events_and_closes() {
    for (policy, json_output) in [
        ("legacy-only", true),
        ("auto", true),
        ("legacy-only", false),
    ] {
        let uri = "test://catalog/watch?view=%2F";
        let (endpoint, task) = peer(Mode::Events, policy == "auto", uri.to_owned());
        let output = run(&endpoint, uri, policy, 5, json_output, false);
        assert!(output.status.success(), "{policy}: {}", stderr_str(&output));
        let stdout = stdout_str(&output);
        assert!(!stdout.contains("unselected-watch-secret"));
        assert!(!stdout.contains("-foreign"));
        if json_output {
            let records: Vec<Value> = stdout
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(records.len(), 4);
            assert_eq!(records[0]["event"], "ready");
            assert_eq!(records[0]["data"]["source"], "local");
            assert_eq!(
                records[1]["data"]["method"],
                "notifications/tools/list_changed"
            );
            assert_eq!(records[2]["data"]["params"]["uri"], uri);
            assert_eq!(
                records[2]["data"]["params"]["_meta"]["legacyWatchCanary"],
                "selected-legacy"
            );
            assert_eq!(records[3]["event"], "ended");
            assert_eq!(
                records[3]["data"],
                json!({"reason": "max_events", "events": 2})
            );
            for record in records {
                assert_eq!(record["schema"], "fastmcp.cli.watch/v1");
                assert_eq!(record["protocolVersion"], "2024-11-05");
            }
        } else {
            assert_eq!(stdout.lines().count(), 4);
            assert!(stdout.lines().all(|line| line.contains("(MCP 2024-11-05)")));
            assert!(!stdout.contains("2026-07-28"));
        }
        let mut expected = Vec::new();
        if policy == "auto" {
            expected.extend(["server/discover", "probe-close"]);
        }
        expected.extend([
            "initialize",
            "notifications/initialized",
            "resources/subscribe",
            "close",
        ]);
        assert_eq!(task.join().unwrap(), expected);
    }
}

#[test]
fn legacy_websocket_watch_refuses_unsupported_or_unadmitted_observation() {
    for mode in [
        Mode::MissingCapability,
        Mode::InvalidAcknowledgement,
        Mode::InvalidNotification,
        Mode::Silent,
    ] {
        let uri = "test://catalog/watch";
        let (endpoint, task) = peer(mode, false, uri.to_owned());
        let output = run(
            &endpoint,
            uri,
            "legacy-only",
            1,
            true,
            matches!(mode, Mode::MissingCapability),
        );
        assert!(
            !output.status.success(),
            "{mode:?} must not fabricate successful observation"
        );
        let stdout = stdout_str(&output);
        let records: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(records.iter().all(|record| record["event"] == "ready"));
        assert!(!stdout.contains("unselected-watch-secret"));
        assert!(!stderr_str(&output).contains("unselected-watch-secret"));
        if matches!(mode, Mode::MissingCapability | Mode::InvalidAcknowledgement) {
            assert!(
                records.is_empty(),
                "{mode:?} must fail before local readiness"
            );
        }
        if matches!(mode, Mode::Silent) {
            assert_eq!(records.len(), 1);
            assert!(stderr_str(&output).contains("--timeout"));
        }
        let mut expected = vec!["initialize", "notifications/initialized"];
        if !matches!(mode, Mode::MissingCapability) {
            expected.push("resources/subscribe");
        }
        expected.push("close");
        assert_eq!(task.join().unwrap(), expected);
    }
}
