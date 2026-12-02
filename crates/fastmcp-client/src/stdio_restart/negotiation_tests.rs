use super::*;
use crate::{ClientProtocolPlan, CoreResult, RequestTimeoutPolicy};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

// The first frame fixes the era for this PID. A rejected modern probe keeps
// its stdin open, so only verified client cleanup can admit the legacy PID.
// Every tools/call commits a visible effect and exits without a response.
const PEER: &str = r#"
printf 'start:%s\n' "$$" >> "$SUPERVISION_LOG"
printf 'config:%s:%s\n' "$PWD" "$SUPERVISION_SENTINEL" >> "$SUPERVISION_LOG"
IFS= read -r opening || exit 81
printf 'opening:%s:%s\n' "$$" "$opening" >> "$SUPERVISION_LOG"
request_id=$(printf '%s\n' "$opening" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
case "$request_id" in ''|*[!0-9]*) exit 82 ;; esac
first=yes
if [ -f "$SUPERVISION_FIRST" ]; then first=no; fi
case "$opening" in
    *'"method":"server/discover"'*)
        printf '%s\n' discover >> "$SUPERVISION_LOG"
        legacy=no
        case "$SUPERVISION_MODE" in
            always-legacy) legacy=yes ;;
            legacy-to-modern) if [ "$first" = yes ]; then legacy=yes; fi ;;
            modern-to-legacy|gated-legacy|timeout-fallback)
                if [ "$first" = no ]; then legacy=yes; fi ;;
        esac
        if [ "$first" = no ]; then
            case "$SUPERVISION_MODE" in
                recognized-modern)
                    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32020,"message":"modern refusal"}}\n' "$request_id"
                    while IFS= read -r ignored; do exit 83; done
                    exit 0 ;;
                malformed)
                    printf '%s\n' not-json
                    while IFS= read -r ignored; do exit 83; done
                    exit 0 ;;
                mixed)
                    printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"mixed","version":"1"}}}\n' "$request_id"
                    while IFS= read -r ignored; do exit 83; done
                    exit 0 ;;
                probe-exit)
                    printf '%s\n' probe-exit-wait >> "$SUPERVISION_LOG"
                    while [ ! -f "$SUPERVISION_GATE" ]; do sleep 0.01; done
                    exit 24 ;;
            esac
        fi
        if [ "$legacy" = yes ]; then
            if [ "$SUPERVISION_MODE" != timeout-fallback ]; then
                printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"initialize required"}}\n' "$request_id"
            fi
            while IFS= read -r ignored; do
                printf '%s\n' mixed-process >> "$SUPERVISION_LOG"
                exit 84
            done
            exit 0
        fi
        era=modern
        printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"restart-negotiation-peer","version":"1"}}}}\n' "$request_id"
        ;;
    *'"method":"initialize"'*)
        printf '%s\n' initialize >> "$SUPERVISION_LOG"
        case "$opening" in *'"protocolVersion":"2024-11-05"'*) ;; *) exit 85 ;; esac
        case "$opening" in *'io.modelcontextprotocol/'*|*'"resultType"'*) exit 86 ;; esac
        if [ "$first" = no ] && [ "$SUPERVISION_MODE" = gated-legacy ]; then
            printf '%s\n' initialize-wait >> "$SUPERVISION_LOG"
            while [ ! -f "$SUPERVISION_GATE" ]; do sleep 0.01; done
        fi
        era=legacy
        printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"restart-negotiation-peer","version":"1"}}}\n' "$request_id"
        IFS= read -r initialized || exit 87
        case "$initialized" in *'"method":"notifications/initialized"'*) ;; *) exit 88 ;; esac
        printf '%s\n' initialized >> "$SUPERVISION_LOG"
        ;;
    *) exit 89 ;;
esac
: > "$SUPERVISION_FIRST"
printf 'operating:%s:%s\n' "$$" "$era" >> "$SUPERVISION_LOG"
while IFS= read -r request; do
    request_id=$(printf '%s\n' "$request" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
    case "$request" in
        *'"method":"tools/list"'*)
            printf '%s\n' list >> "$SUPERVISION_LOG"
            if [ "$era" = modern ]; then
                printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}}\n' "$request_id"
            else
                printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}\n' "$request_id"
            fi
            ;;
        *'"method":"tools/call"'*)
            printf '%s\n' effect >> "$SUPERVISION_LOG"
            exit 23 ;;
        *'"method":"subscriptions/listen"'*)
            printf '%s\n' listen >> "$SUPERVISION_LOG"
            if [ "$era" != modern ]; then exit 90; fi
            printf '{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":%s},"notifications":{"toolsListChanged":true}}}\n' "$request_id"
            ;;
        *'"method":"notifications/cancelled"'*) ;;
        *) exit 91 ;;
    esac
done
"#;

struct Fixture {
    directory: PathBuf,
    log: PathBuf,
    first: PathBuf,
    gate: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let identifier = fastmcp_core::draw_security_identifier().unwrap();
        let mut nonce = String::new();
        for byte in &identifier.as_bytes()[..8] {
            use std::fmt::Write as _;
            write!(nonce, "{byte:02x}").unwrap();
        }
        let directory = std::env::temp_dir().join(format!(
            "fastmcp-supervised-negotiation-{}-{sequence}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        Self {
            log: directory.join("events"),
            first: directory.join("first"),
            gate: directory.join("gate"),
            directory,
        }
    }

    fn events(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn count(&self, event: &str) -> usize {
        self.events().lines().filter(|line| *line == event).count()
    }

    fn pids(&self) -> Vec<i32> {
        self.events()
            .lines()
            .filter_map(|line| line.strip_prefix("start:"))
            .map(|pid| pid.parse().unwrap())
            .collect()
    }

    fn openings(&self) -> Vec<(i32, Value)> {
        self.events()
            .lines()
            .filter_map(|line| line.strip_prefix("opening:"))
            .map(|opening| {
                let (pid, message) = opening.split_once(':').unwrap();
                (pid.parse().unwrap(), serde_json::from_str(message).unwrap())
            })
            .collect()
    }

    fn builder(&self, policy: ProtocolPolicy, mode: &str) -> ClientBuilder {
        ClientBuilder::new()
            .protocol_plan(ClientProtocolPlan::stdio(policy))
            .request_timeout_policy(
                RequestTimeoutPolicy::new(Duration::from_secs(2), Duration::from_secs(2)).unwrap(),
            )
            .working_dir(&self.directory)
            .env("SUPERVISION_LOG", self.log.to_str().unwrap())
            .env("SUPERVISION_FIRST", self.first.to_str().unwrap())
            .env("SUPERVISION_GATE", self.gate.to_str().unwrap())
            .env("SUPERVISION_MODE", mode)
            .env("SUPERVISION_SENTINEL", "same-frozen-configuration")
    }

    async fn connect(
        &self,
        cx: &Cx,
        policy: ProtocolPolicy,
        mode: &str,
        attempts: u32,
    ) -> SupervisedStdioClient {
        self.builder(policy, mode)
            .connect_supervised_stdio_with_cx(cx, "sh", &["-c", PEER], restart_policy(attempts))
            .await
            .unwrap()
    }

    fn assert_isolation(&self, methods: &[&str]) {
        let openings = self.openings();
        let pids = self.pids();
        assert_eq!(openings.len(), methods.len());
        assert_eq!(pids.len(), methods.len());
        for (index, ((pid, message), method)) in openings.iter().zip(methods).enumerate() {
            assert_eq!(*pid, pids[index]);
            assert_eq!(message["method"].as_str(), Some(*method));
            assert!(!pids[..index].contains(pid), "each leg owns a fresh PID");
            if index > 0 {
                assert!(openings[index - 1].1["id"].as_i64() < message["id"].as_i64());
            }
            if *method == "initialize" {
                assert_eq!(message["params"]["protocolVersion"], "2024-11-05");
                assert!(!message.to_string().contains("io.modelcontextprotocol/"));
            }
        }
        assert_eq!(self.count("mixed-process"), 0);
        let expected = format!(
            "config:{}:same-frozen-configuration",
            self.directory.display()
        );
        assert_eq!(self.count(&expected), methods.len());
    }
}

fn restart_policy(attempts: u32) -> StdioRestartPolicy {
    StdioRestartPolicy::new(
        attempts,
        Duration::from_secs(5),
        Duration::from_millis(1),
        Duration::from_millis(5),
    )
    .unwrap()
}

fn assert_reaped(pid: i32) {
    assert_eq!(
        rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap()),
        Err(rustix::io::Errno::SRCH),
        "a replaced PID must already be gone"
    );
}

async fn crash(owner: &mut SupervisedStdioClient, cx: &Cx) {
    let request = owner
        .client_mut()
        .unwrap()
        .start_multiplexed_request(
            cx,
            "tools/call",
            Some(json!({"name": "effect", "arguments": {}})),
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while owner
        .client
        .child
        .as_mut()
        .unwrap()
        .try_wait()
        .unwrap()
        .is_none()
    {
        assert!(Instant::now() < deadline, "the fixture must exit naturally");
        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
    }
    let error = owner
        .client_mut()
        .unwrap()
        .drive_multiplexed_stdio(cx)
        .unwrap_err();
    assert_eq!(
        StdioInterruptedRequest::from_error(&error)
            .unwrap()
            .generation,
        owner.generation()
    );
    drop(request);
}

async fn list_tools(owner: &mut SupervisedStdioClient, cx: &Cx) -> CoreResult {
    owner
        .client_mut()
        .unwrap()
        .request_core_with_cx(cx, &McpRequestCancellation::new(), "tools/list", json!({}))
        .await
        .unwrap()
}

async fn open_catalog(owner: &mut SupervisedStdioClient, cx: &Cx) -> RequestId {
    let cancellation = McpRequestCancellation::new();
    let id = owner
        .open_subscriptions_listener(
            cx,
            &cancellation,
            fastmcp_protocol::SubscriptionFilter {
                tools_list_changed: Some(true),
                ..Default::default()
            },
            SubscriptionTimeoutPolicy::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        owner
            .next_subscription_event_with_cx(cx, &cancellation)
            .await
            .unwrap(),
        StdioSubscriptionEvent::Acknowledged(_)
    ));
    id
}

async fn drop_at_legacy_initialize(
    owner: &mut SupervisedStdioClient,
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    fixture: &Fixture,
) {
    drop_at_event(owner, cx, cancellation, fixture, "initialize-wait").await;
}

async fn drop_at_event(
    owner: &mut SupervisedStdioClient,
    cx: &Cx,
    cancellation: &McpRequestCancellation,
    fixture: &Fixture,
    event: &str,
) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut recovery = Box::pin(owner.recover(cx, cancellation));
    loop {
        poll_fn(|task| {
            assert!(recovery.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        if fixture.count(event) == 1 {
            return;
        }
        assert!(Instant::now() < deadline, "recovery never reached {event}");
        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
    }
}

async fn drop_in_fallback_cleanup(owner: &mut SupervisedStdioClient, cx: &Cx) {
    let cancellation = McpRequestCancellation::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        {
            let mut recovery = Box::pin(owner.recover(cx, &cancellation));
            poll_fn(|task| {
                assert!(recovery.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        if matches!(
            owner.recovery.as_ref().unwrap().phase,
            RecoveryPhase::FallingBack
        ) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "eligible fallback never began cleanup"
        );
        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
    }
}

#[test]
fn supervised_legacy_only_recovery_sends_initialize_first_without_rpc_replay() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .connect(&cx, ProtocolPolicy::LegacyOnly, "legacy", 1)
                .await;
            assert!(matches!(
                list_tools(&mut owner, &cx).await,
                CoreResult::Legacy(_)
            ));
            crash(&mut owner, &cx).await;
            let recovered = owner
                .recover(&cx, &McpRequestCancellation::new())
                .await
                .unwrap();
            assert_eq!(
                (recovered.previous_generation, recovered.generation),
                (1, 2)
            );
            assert_eq!(recovered.previous_protocol_era, ProtocolEra::Legacy2024);
            assert_eq!(recovered.protocol_era, ProtocolEra::Legacy2024);
            assert_eq!(recovered.attempts, 1);
            assert_eq!(owner.client().protocol_policy(), ProtocolPolicy::LegacyOnly);
            assert!(owner.client().server_discovery().is_none());
            assert_eq!(fixture.count("effect"), 1);
            assert_eq!(
                fixture.count("list"),
                1,
                "recovery must not replay ordinary work"
            );
            assert!(matches!(
                list_tools(&mut owner, &cx).await,
                CoreResult::Legacy(_)
            ));
            fixture.assert_isolation(&["initialize", "initialize"]);
            assert_reaped(fixture.pids()[0]);
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_reclassifies_each_replacement_and_preserves_origin_policy() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            for (mode, initial, selected, methods, attempts) in [
                (
                    "modern",
                    ProtocolEra::Modern2026,
                    ProtocolEra::Modern2026,
                    vec!["server/discover", "server/discover"],
                    1,
                ),
                (
                    "always-legacy",
                    ProtocolEra::Legacy2024,
                    ProtocolEra::Legacy2024,
                    vec![
                        "server/discover",
                        "initialize",
                        "server/discover",
                        "initialize",
                    ],
                    2,
                ),
                (
                    "legacy-to-modern",
                    ProtocolEra::Legacy2024,
                    ProtocolEra::Modern2026,
                    vec!["server/discover", "initialize", "server/discover"],
                    1,
                ),
            ] {
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, ProtocolPolicy::Auto, mode, 3).await;
                assert_eq!(owner.client().selected_protocol_era(), Some(initial));
                assert_eq!(owner.client().protocol_policy(), ProtocolPolicy::Auto);
                crash(&mut owner, &cx).await;
                let recovered = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(recovered.previous_protocol_era, initial);
                assert_eq!(recovered.protocol_era, selected);
                assert_eq!(recovered.attempts, attempts);
                assert_eq!(owner.restart_attempts(), u64::from(attempts));
                assert_eq!(owner.client().protocol_policy(), ProtocolPolicy::Auto);
                assert_eq!(
                    owner.client().server_discovery().is_some(),
                    selected == ProtocolEra::Modern2026
                );
                assert_eq!(fixture.count("effect"), 1);
                assert_eq!(fixture.count("list"), 0);
                let listed = list_tools(&mut owner, &cx).await;
                assert_eq!(
                    matches!(listed, CoreResult::Final(_)),
                    selected == ProtocolEra::Modern2026
                );
                fixture.assert_isolation(&methods);
                for pid in fixture.pids().iter().rev().skip(1) {
                    assert_reaped(*pid);
                }
                owner.close_with_cx(&cx).await.unwrap();
            }
        });
}

#[test]
fn supervised_auto_legacy_replacement_reports_unavailable_modern_subscription() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .connect(&cx, ProtocolPolicy::Auto, "modern-to-legacy", 2)
                .await;
            let subscription = open_catalog(&mut owner, &cx).await;
            crash(&mut owner, &cx).await;
            let recovered = owner
                .recover(&cx, &McpRequestCancellation::new())
                .await
                .unwrap();
            assert_eq!(recovered.protocol_era, ProtocolEra::Legacy2024);
            assert_eq!(
                recovered.unavailable_catalog_subscription,
                Some(subscription)
            );
            assert!(recovered.catalog_subscription.is_none());
            assert!(owner.catalog_subscription.is_none());
            assert!(owner.client.live_catalog_subscription.is_none());
            assert_eq!(
                fixture.count("listen"),
                1,
                "modern listen must never enter a legacy PID"
            );
            assert!(matches!(
                list_tools(&mut owner, &cx).await,
                CoreResult::Legacy(_)
            ));
            fixture.assert_isolation(&["server/discover", "server/discover", "initialize"]);
            assert_eq!(fixture.count("effect"), 1);
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_modern_replacement_restores_catalog_with_fresh_id_and_gap() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .connect(&cx, ProtocolPolicy::Auto, "modern", 1)
                .await;
            let subscription = open_catalog(&mut owner, &cx).await;
            crash(&mut owner, &cx).await;
            let recovered = owner
                .recover(&cx, &McpRequestCancellation::new())
                .await
                .unwrap();
            let restored = recovered.catalog_subscription.unwrap();
            assert_eq!(restored.previous_subscription_id, subscription);
            assert!(!restored.subscription_id.correlates_with(&subscription));
            assert!(recovered.unavailable_catalog_subscription.is_none());
            assert_eq!(fixture.count("listen"), 2);
            assert_eq!(fixture.count("effect"), 1);
            assert!(matches!(
                owner
                    .next_subscription_event_with_cx(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap(),
                StdioSubscriptionEvent::Acknowledged(_)
            ));
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_fallback_consumes_the_same_recovery_attempt_budget() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            for policy in [
                restart_policy(1),
                restart_policy(3).with_total_attempt_limit(1).unwrap(),
            ] {
                let fixture = Fixture::new();
                let mut owner = fixture
                    .builder(ProtocolPolicy::Auto, "modern-to-legacy")
                    .connect_supervised_stdio_with_cx(&cx, "sh", &["-c", PEER], policy)
                    .await
                    .unwrap();
                crash(&mut owner, &cx).await;
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::AttemptsExhausted)
                ));
                assert_eq!(owner.generation(), 1);
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(owner.recovery.as_ref().unwrap().attempts, 1);
                assert!(owner.cleanly_settled());
                fixture.assert_isolation(&["server/discover", "server/discover"]);
                assert!(matches!(
                    owner.recover(&cx, &McpRequestCancellation::new()).await,
                    Err(StdioRestartError::AttemptsExhausted)
                ));
                assert_eq!(fixture.count("initialize"), 0);
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            }
        });
}

#[test]
fn supervised_auto_dropped_legacy_handshake_resumes_same_pid_and_original_deadline() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .connect(&cx, ProtocolPolicy::Auto, "gated-legacy", 2)
                .await;
            crash(&mut owner, &cx).await;
            let cancellation = McpRequestCancellation::new();
            drop_at_legacy_initialize(&mut owner, &cx, &cancellation, &fixture).await;
            let deadline = owner.recovery.as_ref().unwrap().deadline;
            let pid = owner.client.child.as_ref().unwrap().id();
            assert_eq!(owner.restart_attempts(), 2);
            assert_eq!(owner.generation(), 1);
            assert!(matches!(
                owner.client_mut(),
                Err(StdioRestartError::RecoveryInProgress)
            ));
            drop_at_legacy_initialize(&mut owner, &cx, &cancellation, &fixture).await;
            assert_eq!(owner.client.child.as_ref().unwrap().id(), pid);
            assert_eq!(owner.recovery.as_ref().unwrap().deadline, deadline);
            std::fs::write(&fixture.gate, b"complete").unwrap();
            let recovered = owner.recover(&cx, &cancellation).await.unwrap();
            assert_eq!(recovered.attempts, 2);
            assert_eq!(recovered.protocol_era, ProtocolEra::Legacy2024);
            assert_eq!(owner.client.child.as_ref().unwrap().id(), pid);
            assert_eq!(fixture.count("initialize"), 1);
            fixture.assert_isolation(&["server/discover", "server/discover", "initialize"]);
            assert_eq!(fixture.count("effect"), 1);
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_cancelled_legacy_handshake_preserves_budget_for_fresh_reclassification() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .connect(&cx, ProtocolPolicy::Auto, "gated-legacy", 4)
                .await;
            crash(&mut owner, &cx).await;
            let cancelled = McpRequestCancellation::new();
            drop_at_legacy_initialize(&mut owner, &cx, &cancelled, &fixture).await;
            let deadline = owner.recovery.as_ref().unwrap().deadline;
            let pid = owner.client.child.as_ref().unwrap().id();
            cancelled.cancel();
            assert!(matches!(
                owner.recover(&cx, &cancelled).await,
                Err(StdioRestartError::Cancelled)
            ));
            assert!(owner.cleanly_settled());
            assert_reaped(pid as i32);
            assert_eq!(owner.restart_attempts(), 2);
            assert_eq!(owner.recovery.as_ref().unwrap().deadline, deadline);
            std::fs::write(&fixture.gate, b"complete").unwrap();
            let recovered = owner
                .recover(&cx, &McpRequestCancellation::new())
                .await
                .unwrap();
            assert_eq!(recovered.attempts, 4);
            assert_eq!(owner.restart_attempts(), 4);
            fixture.assert_isolation(&[
                "server/discover",
                "server/discover",
                "initialize",
                "server/discover",
                "initialize",
            ]);
            assert_eq!(fixture.count("effect"), 1);
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_recognized_modern_and_invalid_output_never_fall_back() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            for mode in ["recognized-modern", "malformed", "mixed"] {
                let fixture = Fixture::new();
                let mut owner = fixture.connect(&cx, ProtocolPolicy::Auto, mode, 3).await;
                crash(&mut owner, &cx).await;
                assert!(
                    matches!(
                        owner.recover(&cx, &McpRequestCancellation::new()).await,
                        Err(StdioRestartError::Connection(_))
                    ),
                    "{mode}"
                );
                assert!(owner.cleanly_settled());
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(fixture.count("initialize"), 0);
                assert_eq!(fixture.count("effect"), 1);
                fixture.assert_isolation(&["server/discover", "server/discover"]);
                assert!(
                    matches!(
                        owner.recover(&cx, &McpRequestCancellation::new()).await,
                        Err(StdioRestartError::Connection(_))
                    ),
                    "{mode}"
                );
                assert_eq!(owner.restart_attempts(), 1);
                owner.close_with_cx(&cx).await.unwrap();
            }
        });
}

#[test]
fn supervised_auto_clean_first_probe_timeout_uses_fresh_legacy_pid() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .builder(ProtocolPolicy::Auto, "timeout-fallback")
                .request_timeout_policy(
                    RequestTimeoutPolicy::new(
                        Duration::from_millis(200),
                        Duration::from_millis(400),
                    )
                    .unwrap(),
                )
                .connect_supervised_stdio_with_cx(&cx, "sh", &["-c", PEER], restart_policy(2))
                .await
                .unwrap();
            crash(&mut owner, &cx).await;
            let recovered = owner
                .recover(&cx, &McpRequestCancellation::new())
                .await
                .unwrap();
            assert_eq!(recovered.attempts, 2);
            assert_eq!(recovered.protocol_era, ProtocolEra::Legacy2024);
            fixture.assert_isolation(&["server/discover", "server/discover", "initialize"]);
            assert_reaped(fixture.pids()[1]);
            assert_eq!(fixture.count("effect"), 1);
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_expired_recovery_cannot_publish_or_reset_legacy_fallback() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .connect(&cx, ProtocolPolicy::Auto, "gated-legacy", 4)
                .await;
            crash(&mut owner, &cx).await;
            let cancellation = McpRequestCancellation::new();
            drop_at_legacy_initialize(&mut owner, &cx, &cancellation, &fixture).await;
            let deadline = Instant::now();
            owner.recovery.as_mut().unwrap().deadline = deadline;
            let pid = owner.client.child.as_ref().unwrap().id();
            assert!(matches!(
                owner.recover(&cx, &cancellation).await,
                Err(StdioRestartError::WindowExpired)
            ));
            assert_eq!(owner.generation(), 1);
            assert_eq!(owner.restart_attempts(), 2);
            assert_eq!(owner.recovery.as_ref().unwrap().deadline, deadline);
            assert!(owner.cleanly_settled());
            assert_reaped(pid as i32);
            assert!(matches!(
                owner.recover(&cx, &McpRequestCancellation::new()).await,
                Err(StdioRestartError::WindowExpired)
            ));
            fixture.assert_isolation(&["server/discover", "server/discover", "initialize"]);
            assert_eq!(fixture.count("effect"), 1);
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_exited_probe_never_authorizes_legacy_fallback() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .connect(&cx, ProtocolPolicy::Auto, "probe-exit", 1)
                .await;
            crash(&mut owner, &cx).await;
            let cancellation = McpRequestCancellation::new();
            drop_at_event(&mut owner, &cx, &cancellation, &fixture, "probe-exit-wait").await;
            std::fs::write(&fixture.gate, b"exit").unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while owner
                .client
                .child
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none()
            {
                assert!(Instant::now() < deadline, "the probe must exit naturally");
                asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
            }
            assert!(matches!(
                owner.recover(&cx, &cancellation).await,
                Err(StdioRestartError::AttemptsExhausted)
            ));
            assert_eq!(owner.restart_attempts(), 1);
            assert_eq!(owner.generation(), 1);
            assert!(owner.cleanly_settled());
            assert_eq!(fixture.count("initialize"), 0);
            fixture.assert_isolation(&["server/discover", "server/discover"]);
            assert_eq!(fixture.count("effect"), 1);
            owner.close_with_cx(&cx).await.unwrap();
        });
}

#[test]
fn supervised_auto_dropped_fallback_cleanup_preserves_leg_and_deadline_after_cancellation() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            for cancel_during_cleanup in [false, true] {
                let fixture = Fixture::new();
                let mut owner = fixture
                    .builder(ProtocolPolicy::Auto, "modern-to-legacy")
                    .owned_process_group(true)
                    .connect_supervised_stdio_with_cx(&cx, "sh", &["-c", PEER], restart_policy(2))
                    .await
                    .unwrap();
                crash(&mut owner, &cx).await;
                // Owned group cleanup has a mandatory yield after retaining its
                // accepted signal, making this a deterministic partial close.
                drop_in_fallback_cleanup(&mut owner, &cx).await;
                let deadline = owner.recovery.as_ref().unwrap().deadline;
                assert_eq!(owner.restart_attempts(), 1);
                assert_eq!(fixture.count("initialize"), 0);
                if cancel_during_cleanup {
                    let cancelled = McpRequestCancellation::new();
                    cancelled.cancel();
                    assert!(matches!(
                        owner.recover(&cx, &cancelled).await,
                        Err(StdioRestartError::Cancelled)
                    ));
                    assert!(matches!(
                        owner.recovery.as_ref().unwrap().phase,
                        RecoveryPhase::FallingBack
                    ));
                    assert!(owner.cleanly_settled());
                    assert_eq!(owner.recovery.as_ref().unwrap().deadline, deadline);
                    assert_eq!(owner.restart_attempts(), 1);
                }
                let recovered = owner
                    .recover(&cx, &McpRequestCancellation::new())
                    .await
                    .unwrap();
                assert_eq!(recovered.attempts, 2);
                assert_eq!(recovered.protocol_era, ProtocolEra::Legacy2024);
                fixture.assert_isolation(&["server/discover", "server/discover", "initialize"]);
                assert_reaped(fixture.pids()[1]);
                assert_eq!(fixture.count("effect"), 1);
                owner.close_with_cx(&cx).await.unwrap();
            }
        });
}

#[test]
fn supervised_auto_unverified_probe_cleanup_vetoes_legacy_spawn() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let fixture = Fixture::new();
            let mut owner = fixture
                .builder(ProtocolPolicy::Auto, "modern-to-legacy")
                .owned_process_group(true)
                .connect_supervised_stdio_with_cx(&cx, "sh", &["-c", PEER], restart_policy(3))
                .await
                .unwrap();
            crash(&mut owner, &cx).await;
            drop_in_fallback_cleanup(&mut owner, &cx).await;
            // The public peer has already supplied the eligible correlated error.
            // This is the same sticky field real transport/group cleanup errors use.
            owner.client.cleanup_error = Some(McpError::internal_error("fixture cleanup failure"));
            assert!(matches!(
                owner.recover(&cx, &McpRequestCancellation::new()).await,
                Err(StdioRestartError::Cleanup(_))
            ));
            assert_eq!(owner.restart_attempts(), 1);
            assert!(owner.client.child_cleanup_complete());
            assert!(owner.client.transport_is_closed());
            assert_eq!(fixture.count("initialize"), 0);
            fixture.assert_isolation(&["server/discover", "server/discover"]);
            assert!(matches!(
                owner.recover(&cx, &McpRequestCancellation::new()).await,
                Err(StdioRestartError::Cleanup(_))
            ));
            assert!(owner.close_with_cx(&cx).await.is_err());
        });
}
