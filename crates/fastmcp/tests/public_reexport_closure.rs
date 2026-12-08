//! Consumer-position proof that the published facade root is NAME-CLOSED:
//! every type the shipped public API *forces a caller to write down* can be
//! named through `fastmcp_rust` alone.
//!
//! WHY THIS CANNOT BE AN INLINE `#[cfg(test)]` TEST. Inside a crate every item
//! is reachable through `crate::`, so an inline test cannot observe a missing
//! re-export at all — it passes identically whether the `use` bringing a type
//! into a module is `pub use` or a private `use`. Only a separate target that
//! links the crate as a dependency sees the published surface. PL-3 states the
//! same rule generally: `cfg(test)` behaviour cannot prove shipped behaviour.
//!
//! WHAT A FAILURE LOOKS LIKE. The assertions here are the import paths and the
//! function signatures, not the `#[test]` bodies. If a re-export is removed or
//! demoted to a private `use`, this target stops COMPILING; it does not fail at
//! run time. The `#[test]` fn exists so the named types are exercised rather
//! than merely imported, which is what separates this from a ceremonial
//! compile-only wrapper (SM-12).
//!
//! WHAT IT DOES NOT PROVE, stated rather than implied. Each line below is one
//! exact path. Integration targets can also see the crate's regular
//! dependencies, so this does not prove that `fastmcp_core` and
//! `fastmcp_protocol` are unreachable by some other route — only that a
//! consumer who writes these paths through the facade succeeds. That is the
//! property the re-exports exist to provide: a caller depending on the facade
//! alone must not have to add a direct dependency on an internal crate to name
//! a type the facade's own API demands. It establishes no aggregate MCP
//! conformance, no profile maturity, and nothing about any type not listed.
//!
//! THE GAP THIS CLOSES. Three closure gaps were fixed in this crate's surface
//! without a consumer-position test, leaving implementation and proof split
//! across different units of work (RH-8). The pre-fix state is the planted
//! negative: before those commits each path below failed to resolve, and the
//! existing coverage read the same types out of `fastmcp_core` DIRECTLY
//! (`crates/fastmcp/tests/auth_00_integration.rs:61`, `use
//! fastmcp_core::partition::{..}`), which is exactly the workaround the
//! re-exports remove and therefore could never have detected their absence.

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

// Every path below goes through `fastmcp_rust`. None of them names
// `fastmcp_core` or `fastmcp_protocol`, which is the entire point.
use std::time::Duration;

use fastmcp_rust::ProcessGenerationGuard;
use fastmcp_rust::http_auth::dpop::{DpopClientError, DpopError, DpopKey, DpopSession};
use fastmcp_rust::http_auth::sampling::{SamplingRunLimits, SamplingToolLoopLimits};
use fastmcp_rust::http_auth::{CanonicalHttpUrl, PartitionAuthorization};
use fastmcp_rust::partition::{CredentialStoreKey, DurableOwnerKey, PartitionDescriptor};

#[test]
fn facade_builders_expose_mrtr_retention_capacity() {
    let _modern = fastmcp_rust::modern::ServerBuilder::new("bounded-interactions", "1.0")
        .mrtr_retention_capacity(2, 4096, 2048)
        .expect("modern callers can bound retained interactions")
        .build();
    assert!(
        fastmcp_rust::modern::ServerBuilder::new("bounded-interactions", "1.0")
            .mrtr_retention_capacity(2, 2048, 4096)
            .is_err()
    );
    #[cfg(feature = "legacy-2024-11-05")]
    let _auto = fastmcp_rust::auto::ServerBuilder::new("bounded-interactions", "1.0")
        .mrtr_retention_capacity(2, 4096, 2048)
        .expect("automatic-era callers share the same modern continuation policy")
        .build();
}

/// `DpopKey::generate` returns `Result<DpopKey, DpopError>`, so a consumer that
/// wraps key generation must be able to name BOTH types. Declared as a real
/// signature because that is the thing under test: the `?` here only compiles
/// if `DpopError` is nameable through the facade.
fn generate_key() -> Result<DpopKey, DpopError> {
    let key = DpopKey::generate()?;
    Ok(key)
}

/// A consumer inspecting a proof failure must name `DpopError` to reach the
/// inner value of `DpopClientError::Proof`. Returning a borrow of the inner
/// error is the minimal signature that forces the name into caller code.
fn proof_failure(error: &DpopClientError) -> Option<&DpopError> {
    match error {
        DpopClientError::Proof(inner) => Some(inner),
        _ => None,
    }
}

/// The `http_auth::oauth::persistence` store constructors take
/// `&PartitionAuthorization` (for example `OAuthRefreshStore::open`), so any
/// consumer writing a wrapper over them must be able to name it. Only the
/// signature is exercised: constructing one needs a `PartitionDescriptor` and
/// an owner key, which are not themselves part of this closure claim.
fn borrows_authorization(authorization: &PartitionAuthorization) -> &PartitionAuthorization {
    authorization
}

/// `McpAppsRoutedMethod` is re-exported from the facade ROOT rather than from
/// `http_auth`, and only under the `apps` feature, so it is named here under
/// the same gate. Without the feature this item is compiled out and proves
/// nothing, which is why the `#[test]` below does not depend on it.
#[cfg(feature = "apps")]
fn names_routed_method(
    method: fastmcp_rust::McpAppsRoutedMethod,
) -> fastmcp_rust::McpAppsRoutedMethod {
    method
}

/// `SamplingRunLimits::new` takes a `SamplingToolLoopLimits` BY VALUE, so any
/// consumer wanting a conversation bound other than the default must write that
/// name. The facade forwards `http_auth` and `sampling` is `pub mod` there, but
/// `fastmcp_protocol::sampling` is NOT a forwarded module and the type is in no
/// explicit facade list, so before the re-export this function could not be
/// written against `fastmcp_rust` alone. That unwritability is the planted
/// negative for this closure claim, in the same form as the three above.
fn builds_sampling_run_limits() -> Result<SamplingRunLimits, ()> {
    let conversation = SamplingToolLoopLimits::new(1, 8, 4096).map_err(|_| ())?;
    SamplingRunLimits::new(conversation, Duration::from_secs(1), 4096).map_err(|_| ())
}

#[test]
fn facade_names_the_sampling_limits_its_run_constructor_demands() {
    // Positive observable: a NON-DEFAULT conversation bound is accepted, which
    // cannot be expressed without naming `SamplingToolLoopLimits`. Reaching
    // `SamplingRunLimits::default()` would prove nothing, because the default
    // never forces the inner type into caller code.
    assert!(
        builds_sampling_run_limits().is_ok(),
        "a non-default sampling conversation bound is constructible via the facade"
    );

    // Negative control differing only in the forbidden dimension: the same
    // constructor, same conversation bound, refuses a zero timeout. Without
    // this, a `new` returning Ok unconditionally would satisfy the positive
    // above (RH-5).
    let conversation =
        SamplingToolLoopLimits::new(1, 8, 4096).expect("the loop bounds are within the ceilings");
    assert!(
        SamplingRunLimits::new(conversation, Duration::ZERO, 4096).is_err(),
        "a zero timeout must be refused, so the positive is not vacuous"
    );
}

/// Builds the descriptor both partition keys derive from. Worth noting that
/// `from_verified_facts` takes only primitives, so a consumer needs no further
/// types to reach this point — the descriptor is the whole prerequisite.
fn verified_descriptor() -> Result<PartitionDescriptor, ()> {
    PartitionDescriptor::from_verified_facts(
        "test-provider",
        1,
        "https://issuer.example.test",
        "https://example.test/mcp",
        "tenant-a",
        "subject-a",
        "client-a",
        1,
        1,
        &[b"https://example.test/mcp"],
    )
    .map_err(|_| ())
}

#[test]
fn facade_names_the_partition_types_its_credential_store_api_demands() {
    // `http_auth::oauth::persistence::OAuthRefreshStore::open` is reachable
    // through the forwarded `http_auth` tree and its THIRD parameter is a
    // `&CredentialStoreKey`, obtainable only via the associated `derive`. So
    // the constructor was reachable while being uncallable: naming the key and
    // its descriptor required a direct dependency on `fastmcp-core`. An earlier
    // fix re-exported only `PartitionAuthorization`, the FOURTH parameter,
    // which left the call still unwritable.
    let descriptor = verified_descriptor().expect("a descriptor builds from verified facts");

    // Positive observable 1: a real credential-store key derives. The opaque
    // key macro emits `as_bytes` as its only accessor, so the 32-byte digest is
    // the observable rather than mere absence of a panic.
    let key = CredentialStoreKey::derive(
        &descriptor,
        "store-main",
        "credential-class-refresh",
        "token-instance-1",
    )
    .expect("a credential store partition derives");
    assert_eq!(key.as_bytes().len(), 32);

    // Positive observable 2: the durable owner key, demanded by
    // `http_auth::managed::tasks::watch::checkpoint::resume`, derives from the
    // same descriptor and is distinct from the credential key — two different
    // partition domains must not collide into one digest.
    let owner = DurableOwnerKey::derive(&descriptor, 7).expect("a durable owner derives");
    assert_ne!(
        owner.as_bytes(),
        key.as_bytes(),
        "distinct partition domains must derive distinct digests"
    );

    // Negative control differing only in the forbidden dimension: same
    // descriptor, same other arguments, but an EMPTY store domain is refused by
    // `require_admission_field`. Without this, a `derive` that accepted
    // anything would satisfy both positives above (RH-5).
    assert!(
        CredentialStoreKey::derive(
            &descriptor,
            "",
            "credential-class-refresh",
            "token-instance-1"
        )
        .is_err(),
        "an empty admission field must be refused, so the positives are not vacuous"
    );

    // `ProcessGenerationGuard` is demanded by `CredentialIoLane::new` in the
    // same forwarded tree. Named at signature level ONLY: `install()` plants a
    // process-global `&'static`, which a test must not inflict on its siblings.
    // Taking the address of a declared fn rather than coercing a closure,
    // matching `borrows_authorization` below — a closure would have to be
    // generic over the lifetime to coerce to this fn pointer type.
    let names_guard: fn(&ProcessGenerationGuard) -> &ProcessGenerationGuard = borrows_guard;
    let _ = names_guard;
}

/// Signature-level companion to the test above: proves the name resolves
/// without installing the process-global that `ProcessGenerationGuard::install`
/// would plant.
fn borrows_guard(guard: &ProcessGenerationGuard) -> &ProcessGenerationGuard {
    guard
}

#[test]
fn facade_root_names_every_type_its_dpop_api_demands() {
    // Positive observable 1: a real key is produced through a signature that
    // names `DpopError`, so the error type is nameable and not merely present.
    let key = generate_key().expect("a DPoP key generates from the facade surface");

    // Positive observable 2: drive the shipped refusal. `DpopSession::new`
    // admits only `https://` endpoints, so a cleartext token endpoint must come
    // back as `DpopClientError::Proof(DpopError::CleartextTarget)` — which can
    // only be asserted by a caller able to name the inner error.
    let cleartext =
        CanonicalHttpUrl::parse("http://example.test/token").expect("a plain http URL parses");
    let resource =
        CanonicalHttpUrl::parse("https://example.test/mcp").expect("an https URL parses");
    let refused = DpopSession::new(key, cleartext, resource)
        .expect_err("a cleartext token endpoint is refused");
    assert!(
        matches!(proof_failure(&refused), Some(DpopError::CleartextTarget)),
        "a cleartext target must surface as Proof(CleartextTarget), got {refused:?}"
    );

    // Negative control for the matcher itself: a non-proof variant must NOT be
    // reported as a proof failure. Without this, `proof_failure` returning
    // `Some(..)` unconditionally would satisfy the assertion above (RH-5).
    assert!(
        proof_failure(&DpopClientError::KeyMismatch).is_none(),
        "only the Proof variant carries an inner DpopError"
    );

    // `PartitionAuthorization` is exercised at the signature level only; taking
    // the function's address proves the type resolved without constructing one.
    let borrow: fn(&PartitionAuthorization) -> &PartitionAuthorization = borrows_authorization;
    let _ = borrow;

    #[cfg(feature = "apps")]
    {
        let routed: fn(fastmcp_rust::McpAppsRoutedMethod) -> fastmcp_rust::McpAppsRoutedMethod =
            names_routed_method;
        let _ = routed;
    }
}

#[cfg(feature = "apps")]
#[test]
fn facade_sampling_effect_is_implementable_and_consent_is_explicit() {
    use fastmcp_rust::{
        Cx, McpAppsHostError, McpAppsSamplingParams, McpAppsSamplingResult, McpAppsWireHostEffects,
        McpRequestCancellation,
    };

    struct ApprovedSampling;

    #[allow(
        clippy::unused_async_trait_impl,
        reason = "The consumer fixture returns immediately through the async effects contract."
    )]
    impl McpAppsWireHostEffects for ApprovedSampling {
        async fn sampling_create_message(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: &McpAppsSamplingParams,
        ) -> Result<McpAppsSamplingResult, McpAppsHostError> {
            assert!(cx.checkpoint().is_ok());
            assert!(!cancellation.is_cancel_requested());
            assert_eq!(params.messages.len(), 1);
            Ok(serde_json::from_value(serde_json::json!({
                "role": "assistant", "model": "consumer-owned-model",
                "content": {"type": "text", "text": "Approved response"}
            }))
            .unwrap())
        }
    }

    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let cancellation = McpRequestCancellation::new();
        // Both public import paths must describe the callback's exact payload.
        let params: fastmcp_rust::modern::McpAppsSamplingParams =
            serde_json::from_value(serde_json::json!({
                "messages": [{"role": "user", "content": {"type": "text", "text": "Summarize"}}],
                "maxTokens": 128
            }))
            .unwrap();
        let capability = fastmcp_rust::modern::McpAppsSamplingCapability::default();
        assert!(capability.tools.is_none());
        let result: fastmcp_rust::modern::McpAppsSamplingResult = ApprovedSampling
            .sampling_create_message(&cx, &cancellation, &params)
            .await
            .unwrap();
        assert_eq!(result.model, "consumer-owned-model");
        assert!(
            ().sampling_create_message(&cx, &cancellation, &params)
                .await
                .is_err()
        );
    });
}

/// MCP Apps embedder control hooks: the TRAIT-METHOD position, which the first
/// closure sweep could not see because it matched only `pub fn` parameter and
/// return lists.
///
/// WHY THIS POSITION IS STRICTLY STRONGER THAN A PARAMETER. The exemption that
/// retired several earlier candidates was "the value is obtainable from a
/// reachable accessor", and for a free function it holds: you can write
/// `f(thing.accessor())` without ever naming the argument's type. A trait impl
/// cannot do that. `impl Trait for MyType` must RESTATE each overridden
/// method's parameter and return types verbatim, so possessing a value is no
/// substitute for being able to write the name. `McpAppsJsonRpcRequestId` is
/// the exact case: it has `new`/`string`/`host` constructors AND public
/// variants, and it was still unnameable through the facade.
///
/// WHAT WAS BROKEN. The facade already exported `McpAppsWireHostPolicy`,
/// `McpAppsWireHostEffects` and `McpAppsHostRequestOutcome` — a trait an
/// embedder implements, a second trait of embedder callbacks, and the enum an
/// Apps request resolves to — while every type their signatures demand lived
/// in `fastmcp_protocol::mcp_apps_bridge`, which the facade did not forward.
/// At the parent commit each path below resolved to NOTHING: all six names
/// occurred exactly 0 times in `crates/fastmcp/src/`, against 4 occurrences of
/// the `McpAppsWireHostEffects` control, so this test is its own planted
/// negative and could not have passed before `pub use
/// fastmcp_protocol::mcp_apps_bridge`.
///
/// NO-CLAIM. Every affected method is DEFAULTED, so the traits were always
/// implementable; what was unreachable was *overriding* the progress,
/// cancellation and initialize hooks without a direct dependency on
/// `fastmcp-protocol`. This proves those six names resolve and that two
/// overrides actually run — nothing about Apps conformance, and nothing about
/// the hooks this test does not override.
#[cfg(feature = "apps")]
// Both lints would delete the proof. `progress` carries no `.await` because
// the trait's declared signature IS the assertion here, and the suggested
// `std::future::ready` would move its two field mutations from poll time to
// construction -- a behaviour change, not a cleanup. `_shape` is a
// function-pointer coercion whose only observable is that it compiles, which
// is exactly what "binding with no side-effect" describes. Same reading as
// `facade_names_the_task_claims_a_custom_store_must_return` below, which
// already carries the second of these two allows for the identical shape.
// Both fire only under `--all-features`: `apps` is not a facade default.
#[allow(clippy::unused_async_trait_impl, clippy::no_effect_underscore_binding)]
#[test]
fn facade_names_the_apps_control_types_its_embedder_hooks_demand() {
    use fastmcp_rust::mcp_apps_bridge::{
        MCP_APPS_HOST_VIEW_PROTOCOL_VERSION, McpAppsBridgeImplementation,
        McpAppsCancelledControlParams, McpAppsCapabilityMarker, McpAppsJsonRpcEnvelope,
        McpAppsJsonRpcError, McpAppsJsonRpcRequestId, McpAppsPinnedHostCapabilities,
        McpAppsPinnedHostContext, McpAppsPinnedInitializeParams, McpAppsPinnedInitializeResult,
        McpAppsPinnedViewCapabilities, McpAppsProgressControlParams, McpAppsRoutedMethod,
    };
    use fastmcp_rust::{
        Cx, JsonValue, McpAppsHostError, McpAppsHostRequestOutcome, McpAppsWireHostConfiguration,
        McpAppsWireHostEffects, McpAppsWireHostPolicy, McpError, McpRequestCancellation,
    };

    #[derive(Default)]
    struct RecordingEffects {
        progress_seen: usize,
        cancels_seen: usize,
        last_progress: f64,
    }

    // The two signatures are the assertion. Each one names a type that could
    // not be written through the facade at the parent commit.
    impl McpAppsWireHostEffects for RecordingEffects {
        async fn progress(
            &mut self,
            request_id: &McpAppsJsonRpcRequestId,
            params: &McpAppsProgressControlParams,
        ) -> Result<(), McpAppsHostError> {
            assert_eq!(request_id, &params.progress_token);
            self.progress_seen += 1;
            self.last_progress = params.progress;
            Ok(())
        }

        fn cancelled(
            &mut self,
            cx: &Cx,
            request_id: &McpAppsJsonRpcRequestId,
            params: &McpAppsCancelledControlParams,
        ) -> Result<(), McpAppsHostError> {
            assert!(cx.checkpoint().is_ok());
            assert_eq!(params.request_id.as_ref(), Some(request_id));
            self.cancels_seen += 1;
            Ok(())
        }
    }

    // External embedders overriding `McpAppsWireHostPolicy::initialize` can
    // delegate directly to `McpAppsWireHostConfiguration::initialize_result`
    // through the facade alone (`bd-ajunk`), then customize allowed host
    // capabilities without reconstructing the pinned wire envelope by hand.
    struct DelegatingInitPolicy {
        tamper_protocol_version: bool,
    }

    impl McpAppsWireHostPolicy for DelegatingInitPolicy {
        async fn initialize(
            &mut self,
            _params: &McpAppsPinnedInitializeParams,
            configuration: &McpAppsWireHostConfiguration,
        ) -> McpAppsPinnedInitializeResult {
            let mut prepared = configuration.initialize_result();
            prepared.host_capabilities.logging = Some(McpAppsCapabilityMarker {});
            if self.tamper_protocol_version {
                prepared.protocol_version = "1999-01-01".to_owned();
            }
            prepared
        }

        async fn dispatch_reused_request(
            &mut self,
            _cx: &Cx,
            _cancellation: &McpRequestCancellation,
            _method: McpAppsRoutedMethod,
            _params: Option<JsonValue>,
        ) -> Result<JsonValue, McpAppsHostError> {
            Err(McpAppsHostError::Core(McpError::method_not_found(
                "closure-test-unused",
            )))
        }
    }

    let _init_result_fn: fn(&McpAppsWireHostConfiguration) -> McpAppsPinnedInitializeResult =
        McpAppsWireHostConfiguration::initialize_result;

    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let request_id = McpAppsJsonRpcRequestId::Number(7);
        let progress_params = McpAppsProgressControlParams {
            progress_token: McpAppsJsonRpcRequestId::Number(7),
            progress: 0.5,
            total: Some(1.0),
            message: None,
        };
        let cancel_params = McpAppsCancelledControlParams {
            request_id: Some(McpAppsJsonRpcRequestId::Number(7)),
            reason: Some("view closed".to_owned()),
        };

        // POSITIVE: both overrides run and mutate embedder-owned state.
        let mut effects = RecordingEffects::default();
        effects
            .progress(&request_id, &progress_params)
            .await
            .unwrap();
        effects.cancelled(&cx, &request_id, &cancel_params).unwrap();
        assert_eq!(effects.progress_seen, 1);
        assert_eq!(effects.cancels_seen, 1);
        assert!((effects.last_progress - 0.5).abs() < f64::EPSILON);

        // NEGATIVE (RH-5): the library's own no-op impl for `()`, invoked with
        // the IDENTICAL arguments and differing only in whether the hook is
        // overridden. It must succeed while recording nothing, which is what
        // makes the counters above attributable to the override rather than to
        // the call. Without this arm the positive passes vacuously.
        ().progress(&request_id, &progress_params).await.unwrap();
        ().cancelled(&cx, &request_id, &cancel_params).unwrap();
        assert_eq!(effects.progress_seen, 1);
        assert_eq!(effects.cancels_seen, 1);

        // POSITIVE (`bd-ajunk`): overriding `McpAppsWireHostPolicy::initialize`
        // through the facade delegates to `configuration.initialize_result()`,
        // preserves pinned protocol metadata, augments allowed capabilities,
        // and passes wire response validation.
        let configuration = McpAppsWireHostConfiguration {
            host_info: McpAppsBridgeImplementation {
                name: "facade-host".to_owned(),
                version: "1.0.0".to_owned(),
            },
            host_capabilities: McpAppsPinnedHostCapabilities::default(),
            host_context: McpAppsPinnedHostContext::default(),
        };
        let init_params = McpAppsPinnedInitializeParams {
            app_info: McpAppsBridgeImplementation {
                name: "facade-view".to_owned(),
                version: "1.0.0".to_owned(),
            },
            app_capabilities: McpAppsPinnedViewCapabilities::default(),
            protocol_version: MCP_APPS_HOST_VIEW_PROTOCOL_VERSION.to_owned(),
        };
        let mut positive_policy = DelegatingInitPolicy {
            tamper_protocol_version: false,
        };
        let delegated = positive_policy
            .initialize(&init_params, &configuration)
            .await;
        assert_eq!(
            delegated.protocol_version,
            MCP_APPS_HOST_VIEW_PROTOCOL_VERSION
        );
        assert_eq!(delegated.host_info.name, "facade-host");
        assert_eq!(
            delegated.host_capabilities.logging,
            Some(McpAppsCapabilityMarker {})
        );
        assert!(
            configuration
                .initialize_result()
                .host_capabilities
                .logging
                .is_none(),
            "delegation must not mutate the source configuration"
        );
        let delegated_value = serde_json::to_value(&delegated).unwrap();
        McpAppsJsonRpcEnvelope::validate_response_for(
            McpAppsRoutedMethod::Initialize,
            &delegated_value,
        )
        .expect("delegated initialize result satisfies wire response admission");

        // NEAR-IDENTICAL PLANTED NEGATIVE (RH-5): identical delegation differing
        // only in a forbidden protocolVersion mutation is rejected by wire
        // response validation while leaving the source configuration unchanged.
        let mut tampered_policy = DelegatingInitPolicy {
            tamper_protocol_version: true,
        };
        let tampered = tampered_policy
            .initialize(&init_params, &configuration)
            .await;
        let tampered_value = serde_json::to_value(&tampered).unwrap();
        assert!(
            McpAppsJsonRpcEnvelope::validate_response_for(
                McpAppsRoutedMethod::Initialize,
                &tampered_value,
            )
            .is_err(),
            "tampered protocolVersion must be rejected by wire response validation"
        );
        assert!(
            configuration
                .initialize_result()
                .host_capabilities
                .logging
                .is_none(),
            "rejected delegation must leave the source configuration unchanged"
        );
    });

    // A peer error must be nameable to be PROPAGATED, not merely matched: the
    // `let` annotation below is what an embedder storing the error in its own
    // type has to write, and matching alone would never have detected its
    // absence because a pattern binds the payload without naming it.
    let outcome = McpAppsHostRequestOutcome::PeerError(McpAppsJsonRpcError {
        code: -32601,
        message: "method not found".to_owned(),
        data: None,
    });
    let stored: McpAppsJsonRpcError = match outcome {
        McpAppsHostRequestOutcome::PeerError(err) => err,
        other => panic!("constructed PeerError must match itself, got {other:?}"),
    };
    assert_eq!(stored.code, -32601);
    assert_eq!(stored.message, "method not found");
    assert!(stored.data.is_none());
}

/// The handler macros' PRIVATE support surface, which is a closure gap with a
/// blast radius the public one does not have: every `#[prompt]` and
/// `#[resource]` user is affected, not just a caller who writes a type name.
///
/// HOW THE MACROS RESOLVE PATHS. `handler_crate_paths`
/// (crates/fastmcp-macros/src/lib.rs:119) tries `crate_name("fastmcp-rust")`
/// first, and on success emits `use <facade>::__private::server as
/// fastmcp_server;` into the expansion. Every generated path is then relative
/// to that alias, so `__private::server` must name everything the macros emit.
///
/// WHAT WAS BROKEN. `__private::server` listed `promote_legacy_tool_content`
/// and neither of its two siblings, while the prompt and resource expansions
/// wrote `::fastmcp_server::promote_legacy_prompt_messages` and
/// `::fastmcp_server::promote_legacy_resource_contents` — with a LEADING `::`,
/// which names an extern crate and deliberately bypasses the alias. Within the
/// very same `quote!` block, `fastmcp_server::BoxFuture` and
/// `fastmcp_server::FinalMethodOutcome` are alias-relative, so the two `::`
/// paths were inconsistent with their own neighbours rather than intentional.
/// For a consumer whose only dependency is `fastmcp-rust` there is no
/// `fastmcp_server` in the extern prelude, so by the documented population
/// those expansions could not resolve: async `#[prompt]` handlers implementing
/// only `get_async`, and async `#[resource]` handlers implementing only
/// `read_async`.
///
/// WHY NOTHING IN THIS REPOSITORY CAUGHT IT, which is the part worth keeping.
/// Cargo gives an integration target its package's own `[dependencies]`, and
/// `fastmcp-server` is one of the facade's (crates/fastmcp/Cargo.toml:5). So
/// inside this workspace `::fastmcp_server` resolves through that dependency
/// and every macro test compiles — including the 17 `#[prompt]` and 2
/// `#[resource]` uses in `tests/macro_expansion.rs`. The defect is invisible to
/// every target this repository can build, which is the same structural blind
/// spot this file's header describes for the public surface. The instrument
/// that would actually catch it is an out-of-workspace consumer depending on
/// `fastmcp-rust` alone, and the repository has none.
///
/// NO-CLAIM, stated because the limit is real. This test proves the re-export
/// half: all three helper paths now resolve through `__private::server` and
/// each one runs. It CANNOT prove the macro half — that dropping the leading
/// `::` makes the expansion resolve for an external consumer — because this
/// target sees `fastmcp-server` either way. That half rests on a language rule
/// plus the in-block consistency noted above, and a bead records the missing
/// out-of-workspace harness as the proper proof.
#[test]
fn facade_private_surface_names_every_promote_helper_the_handler_macros_emit() {
    use fastmcp_rust::__private::server::{
        promote_legacy_prompt_messages, promote_legacy_resource_contents,
        promote_legacy_tool_content,
    };

    // Each path is the assertion; the empty input exercises the one branch all
    // three share without constructing protocol payloads. `tool` is the
    // CONTROL: it was already re-exported, so if it ever fails the cause is the
    // helpers themselves rather than this file's re-export claim.
    let prompt = promote_legacy_prompt_messages(Vec::new());
    let resource = promote_legacy_resource_contents(Vec::new());
    let tool = promote_legacy_tool_content(Vec::new());
    assert!(
        prompt.is_ok() && resource.is_ok() && tool.is_ok(),
        "every promote_legacy_* helper the handler macros emit must be reachable \
         through __private::server and must promote an empty list"
    );
}

/// Traits the facade re-exports BY ITEM, which the module-walking sweep could
/// not see at all: it enumerated types inside FORWARDED modules, and
/// `fastmcp_server`'s `handler`, `proxy` and `tasks` are not forwarded — they
/// are not even public modules in their own crate. Auditing all 44
/// facade-exported traits' method signatures surfaced three types a consumer
/// implementing a published trait must write and could not.
///
/// THE DISCRIMINATOR THAT SEPARATES A GAP FROM A SEALED TYPE, and it is not
/// position alone. All five candidates sat in RETURN position on a defaulted
/// method. For a return, naming is insufficient: the implementor must be able
/// to CONSTRUCT the value. So constructibility decides it.
///
///   gap, constructible          FinalTaskAcceptedInputClaim   pub fn new
///                              FinalTaskInitialWorkClaim     pub fn new
///                              ProxyLegacyPeerNotifications  all fields pub
///   sealed, NOT constructible  UpstreamFinalToolSchemaRegistration
///                                (single private field `_proxy_registration: ()`)
///                              PreparedIncrementalHttpListen
///                                (private fields, no constructor; its own doc
///                                 says stdio backends return `None`)
///
/// The two sealed types are deliberately still unexported. Re-exporting their
/// names would let a consumer write the override signature and never satisfy
/// it, which is worse than the honest `None` the default already returns. A
/// reachability exemption is therefore a property of a position AND a
/// direction, not of a type.
///
/// NO-CLAIM. The bindings below prove that each name resolves and that each
/// constructor is callable at the published path. They do not execute a store
/// or a backend, and they say nothing about the semantics of a custom
/// implementation.
#[cfg(feature = "tasks")]
// Every assertion in this test is at the TYPE level: the two `*_shape`
// functions exist so that `FinalTaskStore`'s exact return positions are written
// out and have to resolve, and the `let _accepted` / `_initial` / `_shapes`
// bindings exist so that the re-exported constructor paths have to resolve and
// coerce. Both lints below are structurally hostile to that technique and their
// suggestions would delete the subject rather than simplify it:
// `unnecessary_wraps` would unwrap returns that must match the trait's
// signature exactly (and that the `_shapes` fn-pointer tuple coerces against),
// and `no_effect_underscore_binding` would remove the bindings that ARE the
// proof. A test whose observable is "this compiles" has no run-time effect by
// construction.
#[allow(clippy::unnecessary_wraps, clippy::no_effect_underscore_binding)]
#[test]
fn facade_names_the_task_claims_a_custom_store_must_return() {
    use fastmcp_rust::{
        FinalTaskAcceptedInputClaim, FinalTaskId, FinalTaskInitialWorkClaim,
        FinalTaskInputResponses, FinalTaskSnapshot, FinalTaskWorkDescriptor, McpResult,
    };

    // The exact return positions on `FinalTaskStore` that could not be written
    // before these re-exports: `mod tasks;` is private in fastmcp-server, so
    // neither name resolved for any external implementor, facade or not.
    fn input_handoff_override_shape(
        _expected: &FinalTaskSnapshot,
        _owner_id: &str,
    ) -> McpResult<Option<FinalTaskAcceptedInputClaim>> {
        Ok(None)
    }
    fn initial_work_handoff_override_shape(
        _expected: &FinalTaskSnapshot,
        _owner_id: &str,
    ) -> McpResult<Option<FinalTaskInitialWorkClaim>> {
        Ok(None)
    }

    // Naming is not enough in a return position, so bind both constructors at
    // their published paths. The coercion fixes `impl Into<String>` to
    // `String`, which is what makes these fn-pointer bindings type-check.
    let _accepted: fn(
        FinalTaskId,
        u64,
        String,
        FinalTaskWorkDescriptor,
        FinalTaskInputResponses,
    ) -> FinalTaskAcceptedInputClaim = FinalTaskAcceptedInputClaim::new;
    let _initial: fn(
        FinalTaskId,
        u64,
        String,
        FinalTaskWorkDescriptor,
    ) -> FinalTaskInitialWorkClaim = FinalTaskInitialWorkClaim::new;

    // The four bindings above cannot be CALLED from outside the crate, and that
    // is correct rather than a shortcoming: `FinalTaskSnapshot` derives only
    // Clone and Debug and exposes no constructor, because a store RECEIVES a
    // snapshot instead of minting one. So the `expected` parameter is sealed
    // while the returns are not, which is exactly why the returns needed
    // exporting and the parameter did not.
    let _shapes: (
        fn(&FinalTaskSnapshot, &str) -> McpResult<Option<FinalTaskAcceptedInputClaim>>,
        fn(&FinalTaskSnapshot, &str) -> McpResult<Option<FinalTaskInitialWorkClaim>>,
    ) = (
        input_handoff_override_shape,
        initial_work_handoff_override_shape,
    );

    // What CAN execute here is the published constructor of the descriptor both
    // claims carry, so this leg is on the same path rather than filler.
    // POSITIVE: a non-null descriptor is accepted.
    let descriptor = FinalTaskWorkDescriptor::new(serde_json::json!({"op": "reindex"}))
        .expect("a non-null work descriptor must be accepted through the facade");
    assert!(!descriptor.as_value().is_null());

    // NEGATIVE (RH-5): the same call differing only in the one forbidden
    // dimension the constructor documents, so the positive is not vacuous.
    assert!(
        FinalTaskWorkDescriptor::new(serde_json::Value::Null).is_err(),
        "a null work descriptor must be refused"
    );
}

/// Companion to the above for the proxy profile: `ProxyBackend` is a published
/// trait an external backend implements, and this is the return type of its
/// defaulted `take_legacy_peer_notifications`. It was reachable at the
/// fastmcp-server crate root and missing only from the facade, so unlike the
/// task claims this one was a facade-only gap.
#[cfg(feature = "proxy")]
#[test]
fn facade_names_and_builds_the_proxy_legacy_notifications_a_backend_returns() {
    use fastmcp_rust::{LoggingLevel, ProgressParams, ProxyLegacyPeerNotifications};

    // Built rather than merely named, because a return position demands it.
    // Every field type has to be reachable too, which is the half a name-only
    // check would have missed.
    let notifications = ProxyLegacyPeerNotifications {
        updated_uris: vec!["https://example.test/resource".to_owned()],
        log_messages: vec![(LoggingLevel::Warning, serde_json::json!({"msg": "drained"}))],
        progress: Vec::<ProgressParams>::new(),
    };

    assert_eq!(notifications.updated_uris.len(), 1);
    assert_eq!(notifications.log_messages.len(), 1);
    assert!(notifications.progress.is_empty());
}

/// Public metrics configuration, rendering and errors use only facade imports.
#[test]
fn facade_operator_prometheus_exports_are_usable_without_internal_crates() {
    use fastmcp_rust::{
        HttpMetricsConfig, HttpServerConfig, MAX_OPERATOR_PROMETHEUS_BYTES,
        OPERATOR_PROMETHEUS_CONTENT_TYPE, OPERATOR_PROMETHEUS_SCHEMA_VERSION,
        OperatorConnectionCapacity, OperatorConnectionCounters, OperatorLifecycle,
        OperatorMetricsError, OperatorProfile, OperatorSnapshot,
    };

    let config = HttpServerConfig::new().metrics(HttpMetricsConfig::public("/metrics"));
    let _: &fastmcp_rust::server::HttpMetricsConfig = config.metrics.as_ref().unwrap();
    let snapshot = OperatorSnapshot::http_connections(
        std::time::Instant::now(),
        7,
        OperatorProfile::Modern,
        OperatorLifecycle::Running,
        OperatorConnectionCapacity {
            limit: 2,
            active: 1,
            reserved: 0,
        },
        OperatorConnectionCounters::default(),
    );
    let text = snapshot.prometheus_text().unwrap();
    assert!(text.len() <= MAX_OPERATOR_PROMETHEUS_BYTES);
    assert_eq!(OPERATOR_PROMETHEUS_SCHEMA_VERSION, 1);
    assert!(OPERATOR_PROMETHEUS_CONTENT_TYPE.starts_with("text/plain;"));
    assert!(text.contains("fastmcp_operator_http_connections_active{profile=\"modern\"} 1\n"));
    let error: fastmcp_rust::core::OperatorMetricsError = snapshot
        .prometheus_text_with_limit(text.len() - 1)
        .unwrap_err();
    assert_eq!(error, OperatorMetricsError::ByteLimitExceeded);
}

/// Live consumer-position proof that `fastmcp_rust::modern::Server` exposes
/// origin-guarded secured HTTP (and native HTTPS signatures) with live `/ready`
/// and graceful `operator_handle().begin_drain()` through the facade alone.
#[test]
fn facade_modern_server_binds_secured_http_with_readiness_and_drain_positive_and_planted_negative()
{
    use std::io::{Read, Write};
    use std::net::TcpStream;

    use fastmcp_rust::http_admission::HttpEndpointConfig as AdmissionEndpointConfig;
    use fastmcp_rust::modern::{
        HttpAdmissionLimits, HttpSecurityPolicy, SecuredHttpIoLimits, ServerBuilder,
    };
    use fastmcp_rust::{
        HttpServerConfig, HttpServerShutdown, OperatorLifecycle, OperatorSnapshotSource,
    };

    fn exchange_http(addr: std::net::SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .expect("connect to secured HTTP listener");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("set write timeout");
        stream
            .write_all(request.as_bytes())
            .expect("write HTTP request");
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf);
        String::from_utf8(buf).expect("UTF-8 HTTP response")
    }

    let limits = HttpAdmissionLimits::new(32, 16 * 1024, 64 * 1024).expect("admission limits");
    let endpoint = AdmissionEndpointConfig::new("/mcp", limits).expect("endpoint config");
    let policy = HttpSecurityPolicy::new(endpoint, "http://mcp.example.test", vec![])
        .expect("security policy");
    let io_limits = SecuredHttpIoLimits::new(Duration::from_secs(5), Duration::from_secs(5))
        .expect("io limits")
        .with_handshake_timeout(Duration::from_secs(5))
        .expect("handshake timeout");

    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime");

    runtime.block_on(async {
        let cx = fastmcp_rust::Cx::current().expect("current runtime Cx");

        // PLANTED NEGATIVE 1 (RH-5): mismatched policy MCP path fails before binding.
        let wrong_endpoint =
            AdmissionEndpointConfig::new("/other", limits).expect("mismatched endpoint");
        let wrong_policy =
            HttpSecurityPolicy::new(wrong_endpoint, "http://mcp.example.test", vec![])
                .expect("mismatched policy");
        assert!(
            ServerBuilder::new("secured-facade-mismatch", "1.0.0")
                .build()
                .bind_secured_http(&cx, "127.0.0.1:0", wrong_policy)
                .await
                .is_err(),
            "mismatched MCP path must fail before binding a socket"
        );

        let bound = ServerBuilder::new("secured-facade-live", "1.0.0")
            .http_config(HttpServerConfig::new().max_connections(2))
            .build()
            .bind_secured_http(&cx, "127.0.0.1:0", policy)
            .await
            .expect("bind secured HTTP through facade")
            .with_io_limits(io_limits);
        assert!(!bound.is_https());
        let addr = bound.local_addr().expect("bound local addr");
        let operator = bound.operator_handle();
        let cancel_cx = cx.clone();

        let probe = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while !operator
                .operator_snapshot()
                .is_ok_and(|snap| snap.lifecycle() == OperatorLifecycle::Running)
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "secured listener did not reach Running"
                );
                std::thread::sleep(Duration::from_millis(5));
            }

            // POSITIVE: matching configured Host gets 200 ready JSON with no-store.
            let ready = exchange_http(
                addr,
                "GET /ready HTTP/1.1\r\nHost: mcp.example.test\r\nConnection: close\r\n\r\n",
            );
            assert!(
                ready.starts_with("HTTP/1.1 200 "),
                "expected 200 ready, got: {ready}"
            );
            assert!(
                ready.to_ascii_lowercase().contains("cache-control: no-store"),
                "readiness must be uncacheable: {ready}"
            );
            assert!(
                ready.contains("\"status\":\"ready\""),
                "expected ready status: {ready}"
            );

            // PLANTED NEGATIVE 2 (RH-5): same request differing only in Host is rejected 403.
            let wrong_host = exchange_http(
                addr,
                "GET /ready HTTP/1.1\r\nHost: evil.example.test\r\nConnection: close\r\n\r\n",
            );
            assert!(
                wrong_host.starts_with("HTTP/1.1 403 "),
                "mismatched Host must be rejected 403, got: {wrong_host}"
            );

            // PLANTED NEGATIVE 3 (RH-5): untrusted browser Origin is rejected 403.
            let wrong_origin = exchange_http(
                addr,
                "GET /ready HTTP/1.1\r\nHost: mcp.example.test\r\nOrigin: https://evil.example.test\r\nConnection: close\r\n\r\n",
            );
            assert!(
                wrong_origin.starts_with("HTTP/1.1 403 "),
                "untrusted Origin must be rejected 403, got: {wrong_origin}"
            );

            // POSITIVE: begin_drain() flips /ready to 503 stopping while /health stays 200.
            operator.begin_drain().expect("begin graceful drain");
            let draining = exchange_http(
                addr,
                "GET /ready HTTP/1.1\r\nHost: mcp.example.test\r\nConnection: close\r\n\r\n",
            );
            assert!(
                draining.starts_with("HTTP/1.1 503 "),
                "draining listener must return 503 on /ready, got: {draining}"
            );
            assert!(
                draining.contains("\"lifecycle\":\"stopping\""),
                "expected stopping lifecycle: {draining}"
            );
            let health = exchange_http(
                addr,
                "GET /health HTTP/1.1\r\nHost: mcp.example.test\r\nConnection: close\r\n\r\n",
            );
            assert!(
                health.starts_with("HTTP/1.1 200 "),
                "/health liveness must remain 200 during drain, got: {health}"
            );

            cancel_cx.set_cancel_requested(true);
        });

        let shutdown = bound.serve(&cx).await.expect("serve secured HTTP");
        probe.join().expect("probe thread succeeded");
        assert!(matches!(shutdown, HttpServerShutdown::Quiescent));
    });
}

#[cfg(feature = "enterprise-auth")]
#[test]
fn facade_exposes_enterprise_exchange_driver_types() {
    use fastmcp_rust::http_auth::enterprise::response::{
        EnterpriseAuthorizationStage, EnterpriseBoundAccessToken, EnterpriseClientSecret,
        EnterpriseExchangeDriver, EnterpriseExchangeError, EnterpriseExchangeObservation,
        EnterpriseHttpAuthorization, EnterpriseHttpAuthorizationOutcome,
        EnterpriseHttpSamlAuthorization, EnterpriseHttpSamlRefreshAuthorization,
        EnterpriseHttpSamlRefreshAuthorizationOutcome, ReservedSamlRefreshTokenCustody,
        ReservedSamlRefreshedIdJag,
    };
    use fastmcp_rust::http_auth::enterprise::saml::{
        SamlRefreshTokenCustody, SamlRefreshTokenRevocationHandle,
    };
    use fastmcp_rust::modern::providers::JwtResourceVerifier;
    use fastmcp_rust::modern::{
        ENTERPRISE_AUTHORIZATION_EXTENSION_ID, EnterpriseAuthProvider,
        EnterpriseResourceConfiguration, EnterpriseResourceError, EnterpriseResourcePolicy,
    };

    assert_eq!(
        ENTERPRISE_AUTHORIZATION_EXTENSION_ID,
        fastmcp_rust::ENTERPRISE_AUTHORIZATION_EXTENSION_ID
    );
    assert_eq!(
        ENTERPRISE_AUTHORIZATION_EXTENSION_ID,
        fastmcp_rust::server::ENTERPRISE_AUTHORIZATION_EXTENSION_ID
    );
    let _: Option<EnterpriseAuthProvider> = None;
    let _: Option<fastmcp_rust::server::EnterpriseAuthProvider> = None;
    let _: Option<EnterpriseResourceConfiguration> = None;
    let _: Option<EnterpriseResourceError> = None;
    let _: Option<EnterpriseResourcePolicy> = None;
    let _: Option<JwtResourceVerifier> = None;

    let secret = EnterpriseClientSecret::try_new("facade-enterprise-secret")
        .expect("non-empty ASCII enterprise secret must succeed");
    assert!(!format!("{secret:?}").contains("facade-enterprise-secret"));
    // PLANTED NEGATIVE (RH-5): empty and newline-bearing secrets are rejected.
    assert_eq!(
        EnterpriseClientSecret::try_new("").unwrap_err(),
        EnterpriseExchangeError::InvalidConfiguration
    );
    assert_eq!(
        EnterpriseClientSecret::try_new("bad\nsecret").unwrap_err(),
        EnterpriseExchangeError::InvalidConfiguration
    );
    let _: Option<EnterpriseExchangeDriver> = None;
    let _: Option<EnterpriseBoundAccessToken> = None;
    let _: Option<EnterpriseExchangeObservation> = None;
    let _: Option<EnterpriseAuthorizationStage> = None;
    let _: Option<EnterpriseHttpAuthorization<'_>> = None;
    let _: Option<EnterpriseHttpAuthorizationOutcome> = None;
    let _: Option<EnterpriseHttpSamlAuthorization<'_>> = None;
    let _: Option<EnterpriseHttpSamlRefreshAuthorization<'_>> = None;
    let _: Option<EnterpriseHttpSamlRefreshAuthorizationOutcome> = None;
    let _: Option<ReservedSamlRefreshTokenCustody> = None;
    let _: Option<ReservedSamlRefreshedIdJag> = None;
    let _: Option<SamlRefreshTokenCustody> = None;
    let _: Option<SamlRefreshTokenRevocationHandle> = None;
}

/// Live consumer-position proof that `fastmcp_rust::modern::ServerBuilder`
/// (and `auto` / `legacy_2024` builders when compiled) expose first-class
/// `transformed_tool`, `response_caching`, `rate_limiting`, logging/console
/// toggles, and builder inspection getters through the facade alone.
#[test]
fn facade_server_builders_expose_middleware_transforms_and_logging_live() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use fastmcp_rust::memory::create_memory_transport_pair;
    use fastmcp_rust::modern::{
        ArgTransform, ClientInfo, FinalCoreResult, MemoryClient, RateLimitingMiddleware,
        ResponseCachingMiddleware, ServerBuilder, ToolHandler, TransformedTool,
    };
    use fastmcp_rust::{
        Content, CoreResult, LoggingConfig, McpContext, McpError, McpRequestCancellation,
        McpResult, Tool, json,
    };

    struct RawLookupTool {
        invocations: Arc<AtomicUsize>,
    }

    impl ToolHandler for RawLookupTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "raw_lookup".to_owned(),
                description: Some("raw search".to_owned()),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "q": { "type": "string" },
                        "n": { "type": "integer" }
                    },
                    "required": ["q", "n"]
                }),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(&self, _ctx: &McpContext, arguments: serde_json::Value) -> McpResult<Vec<Content>> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            let q = arguments
                .get("q")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| McpError::invalid_params("missing q"))?;
            let n = arguments
                .get("n")
                .and_then(serde_json::Value::as_i64)
                .ok_or_else(|| McpError::invalid_params("missing n"))?;
            Ok(vec![Content::Text {
                text: format!("{q}:{n}"),
            }])
        }
    }

    let builder = ServerBuilder::new("parity-live", "1.0.0")
        .logging(LoggingConfig::default())
        .mask_error_details(true)
        .strict_input_validation(true)
        .log_timestamps(false)
        .log_targets(false)
        .log_file_line(false)
        .plain_mode();
    assert!(builder.is_error_masking_enabled());
    assert!(builder.is_strict_input_validation_enabled());
    assert!(!builder.console_config().log_timestamps);

    let invocations = Arc::new(AtomicUsize::new(0));
    let transformed = TransformedTool::from_tool(RawLookupTool {
        invocations: Arc::clone(&invocations),
    })
    .name("search")
    .description("Friendly renamed lookup")
    .transform_arg("q", ArgTransform::new().name("query"))
    .transform_arg("n", ArgTransform::new().name("limit").default(5))
    .build();

    let server = builder
        .rate_limiting(RateLimitingMiddleware::new(0.001).burst_capacity(2))
        .response_caching(
            ResponseCachingMiddleware::new()
                .list_ttl_secs(60)
                .call_ttl_secs(60)
                .include_tools(vec!["search".to_owned()]),
        )
        .transformed_tool(transformed)
        .build();

    #[cfg(feature = "legacy-2024-11-05")]
    {
        let auto_builder = fastmcp_rust::auto::ServerBuilder::new("parity-auto", "1.0.0")
            .logging(LoggingConfig::default())
            .log_timestamps(false)
            .log_targets(false)
            .log_file_line(false)
            .mask_error_details(false)
            .strict_input_validation(false)
            .plain_mode()
            .force_color()
            .rate_limiting(RateLimitingMiddleware::new(10.0))
            .response_caching(ResponseCachingMiddleware::new())
            .transformed_tool(
                TransformedTool::from_tool(RawLookupTool {
                    invocations: Arc::new(AtomicUsize::new(0)),
                })
                .name("auto_search")
                .build(),
            );
        assert!(!auto_builder.is_error_masking_enabled());
        assert!(!auto_builder.is_strict_input_validation_enabled());
        let _ = auto_builder.console_config();
        let _ = auto_builder.build();

        let legacy_builder = fastmcp_rust::legacy_2024::ServerBuilder::new("parity-2024", "1.0.0")
            .logging(LoggingConfig::default())
            .log_timestamps(false)
            .log_targets(false)
            .log_file_line(false)
            .mask_error_details(true)
            .strict_input_validation(true)
            .plain_mode()
            .force_color()
            .rate_limiting(RateLimitingMiddleware::new(10.0))
            .response_caching(ResponseCachingMiddleware::new())
            .transformed_tool(
                TransformedTool::from_tool(RawLookupTool {
                    invocations: Arc::new(AtomicUsize::new(0)),
                })
                .name("legacy_search")
                .build(),
            );
        assert!(legacy_builder.is_error_masking_enabled());
        assert!(legacy_builder.is_strict_input_validation_enabled());
        let _ = legacy_builder.console_config();
        let _ = legacy_builder.build();
    }

    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime");
    runtime.block_on(async {
        let cx = fastmcp_rust::Cx::current().expect("runtime Cx");
        let (client_transport, server_transport) = create_memory_transport_pair();
        let mut server_task = cx
            .spawn(move |server_cx| async move { server.serve_memory(&server_cx, server_transport).await })
            .expect("spawn server");

        // Initial discovery on `server/discover` (its own per-method bucket).
        let mut client = MemoryClient::builder(ClientInfo {
            name: "parity-client".to_owned(),
            version: "1.0.0".to_owned(),
        })
        .connect(&cx, client_transport)
        .await
        .expect("connect modern client");
        let cancellation = McpRequestCancellation::new();

        // Request 1 of burst 2 on `tools/call` (POSITIVE): renamed tool + renamed arg + default injection.
        let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) = client
            .call_tool(&cx, &cancellation, "search", json!({"query": "rust"}))
            .await
            .expect("first transformed tool call must succeed")
        else {
            panic!("expected FinalCoreResult::ToolsCall");
        };
        assert_eq!(
            serde_json::to_value(result.payload).expect("serialize result")["content"][0]["text"],
            "rust:5"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 1);

        // Request 2 of burst 2 on `tools/call` (POSITIVE): identical call served from ResponseCachingMiddleware.
        let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) = client
            .call_tool(&cx, &cancellation, "search", json!({"query": "rust"}))
            .await
            .expect("second identical call must succeed from cache")
        else {
            panic!("expected FinalCoreResult::ToolsCall");
        };
        assert_eq!(
            serde_json::to_value(result.payload).expect("serialize cached result")["content"][0]
                ["text"],
            "rust:5"
        );
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            1,
            "response_caching must serve the second identical call without re-invoking the tool"
        );

        // Request 3 on `tools/call` (PLANTED NEGATIVE RH-5): per-method burst capacity 2 exhausted.
        let err = client
            .call_tool(&cx, &cancellation, "search", json!({"query": "rust"}))
            .await
            .expect_err("third tools/call beyond burst 2 must be rejected by rate_limiting");
        assert_eq!(
            i32::from(err.code),
            fastmcp_rust::rate_limiting::RATE_LIMIT_ERROR_CODE,
            "expected RATE_LIMIT_ERROR_CODE (-32005), got {err:?}"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 1);

        client.close(&cx).expect("close client");
        server_task
            .join(&cx)
            .await
            .expect("join server task")
            .expect("server settles cleanly");
    });
}

/// Live consumer-position proof that `fastmcp_rust::modern::ClientBuilder`
/// (and `auto::ClientBuilder` / `legacy_2024::ClientBuilder` when compiled)
/// wire `http_resource_root_certificate`, `subscription_timeout_policy`, and
/// `application_retry_config` through the facade alone: connects over real
/// private-CA loopback TLS, executes a tool call, and enforces RH-5 negatives
/// (cleartext target rejected, mismatched target rejected, untrusted CA refused).
#[test]
fn facade_modern_client_builder_connects_over_private_ca_tls_and_enforces_planted_negatives() {
    use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
    use fastmcp_rust::modern::{
        ClientBuilder, ModernHttpExecutorError, ServerBuilder, SubscriptionTimeoutPolicy,
        ToolHandler,
    };
    use fastmcp_rust::tls::{
        Certificate, CertificateChain, ClientAuth, PrivateKey, RootCertStore, TlsAcceptorBuilder,
        TlsError,
    };
    use fastmcp_rust::{
        Content, HttpServerConfig, McpContext, McpRequestCancellation, McpResult,
        OperatorSnapshotSource, Tool, json,
    };

    // TEST ONLY. Private 2020-2049 ECDSA test CA + localhost/127.0.0.1 leaf.
    const ROOT: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";
    const LEAF: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBjjCCATSgAwIBAgICA+owCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABPPKylLna9VpWAlpshHBhSsQHNOv3BaEGX4HSBhHiBVel0ce+qfHF15O\n0T63Zlp7TtxlMdEY+rPpgioSFDQVadijYzBhMAwGA1UdEwEB/wQCMAAwLAYDVR0R\nBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQM\nMAoGCCsGAQUFBwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA\n6qrAr2qp/t6K62T9Et2mUU/zfd4kJb+ekyoAim1yTFcCICb6SdVY2fg15/SXf0vE\nIvYelqtTk8FQInCEcIxvfF3m\n-----END CERTIFICATE-----\n";
    const KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcCe44IBKhbw+D/s7\nBjDHOOV0g+EoxFno7VJGKhJeer2hRANCAATzyspS52vVaVgJabIRwYUrEBzTr9wW\nhBl+B0gYR4gVXpdHHvqnxxdeTtE+t2Zae07cZTHRGPqz6YIqEhQ0FWnY\n-----END PRIVATE KEY-----\n";

    struct TlsPingTool;
    impl ToolHandler for TlsPingTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "tls_ping".to_owned(),
                description: Some("private-CA TLS ping".to_owned()),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(&self, _ctx: &McpContext, _arguments: serde_json::Value) -> McpResult<Vec<Content>> {
            Ok(vec![Content::Text {
                text: "pong-tls".to_owned(),
            }])
        }
    }

    let root = Certificate::from_pem(ROOT)
        .expect("parse test root PEM")
        .remove(0);
    // PLANTED NEGATIVE 0 (RH-5): malformed PEM fails with the re-exported `tls::TlsError`
    // and mTLS `ClientAuth`/`RootCertStore` resolve through `fastmcp_rust::tls` alone.
    let malformed_pem_err: TlsError = Certificate::from_pem(b"not-a-valid-pem")
        .expect_err("malformed PEM must fail closed with TlsError");
    assert!(!malformed_pem_err.to_string().is_empty());
    assert!(matches!(
        ClientAuth::Required(RootCertStore::empty()),
        ClientAuth::Required(_)
    ));
    let sub_policy = SubscriptionTimeoutPolicy::new(Duration::from_secs(15), Duration::from_mins(5))
        .expect("valid subscription timeout policy");

    // PLANTED NEGATIVE 1 (RH-5): cleartext http:// root-cert binding is rejected.
    let cleartext = CanonicalHttpUrl::parse("http://127.0.0.1:8080/mcp").unwrap();
    assert!(
        matches!(
            ClientBuilder::new()
                .http_resource_root_certificate(cleartext.clone(), root.clone()),
            Err(ModernHttpExecutorError::InvalidResourceTlsTrust)
        ),
        "cleartext http:// must be refused for private-CA root binding"
    );

    // PLANTED NEGATIVE 2 (RH-5): mismatched second HTTPS target is rejected.
    let first_https = CanonicalHttpUrl::parse("https://127.0.0.1:8443/mcp").unwrap();
    let other_https = CanonicalHttpUrl::parse("https://127.0.0.1:9443/mcp").unwrap();
    assert!(
        matches!(
            ClientBuilder::new()
                .http_resource_root_certificate(first_https.clone(), root.clone())
                .expect("first HTTPS root binds cleanly")
                .http_resource_root_certificate(other_https.clone(), root.clone()),
            Err(ModernHttpExecutorError::ResourceTlsTargetMismatch)
        ),
        "binding a second mismatched HTTPS target must fail closed"
    );

    #[cfg(feature = "legacy-2024-11-05")]
    {
        assert!(matches!(
            fastmcp_rust::auto::ClientBuilder::new()
                .subscription_timeout_policy(sub_policy)
                .application_retry_config(1, 10)
                .http_resource_root_certificate(cleartext, root.clone()),
            Err(ModernHttpExecutorError::InvalidResourceTlsTrust)
        ));
        let _auto_ok = fastmcp_rust::auto::ClientBuilder::new()
            .subscription_timeout_policy(sub_policy)
            .application_retry_config(1, 10)
            .http_resource_root_certificate(first_https, root.clone())
            .expect("auto builder binds private-CA root for modern HTTPS");
        let _legacy_ok = fastmcp_rust::legacy_2024::ClientBuilder::new()
            .application_retry_config(1, 10);
    }

    // Spin up a real modern::Server fronted by a loopback TLS acceptor on an
    // ephemeral port and exercise real private-CA TLS MCP traffic through the facade.
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let server_thread = std::thread::spawn(move || {
        let rt = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().expect("server reactor"))
            .blocking_threads(0, 4)
            .build()
            .expect("server runtime");
        rt.block_on(async move {
            let cx = fastmcp_rust::Cx::current().expect("server runtime Cx");
            let http_server = ServerBuilder::new("facade-tls-server", "1.0.0")
                .http_config(HttpServerConfig::new().max_connections(4))
                .tool(TlsPingTool)
                .build()
                .bind_http(&cx, "127.0.0.1:0")
                .await
                .expect("bind modern HTTP server");
            let upstream_addr = http_server.local_addr().expect("HTTP local addr");
            let operator = http_server.operator_handle();
            let http_cx = cx.clone();
            let mut http_task = cx
                .spawn(move |_| async move { http_server.serve(&http_cx).await })
                .expect("spawn modern HTTP server");

            let tls_listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback TLS listener");
            let tls_addr = tls_listener.local_addr().expect("TLS local addr");
            let acceptor = TlsAcceptorBuilder::new(
                CertificateChain::from_pem(LEAF).expect("test leaf"),
                PrivateKey::from_pem(KEY).expect("test key"),
            )
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .build()
            .expect("build TLS acceptor");
            let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !operator
                .operator_snapshot()
                .is_ok_and(|snap| snap.lifecycle() == fastmcp_rust::OperatorLifecycle::Running)
            {
                assert!(
                    std::time::Instant::now() < ready_deadline,
                    "modern HTTP upstream did not reach Running"
                );
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            let _ = ready_tx.send((tls_addr, cx.clone()));

            while cx.checkpoint().is_ok() {
                let Ok(Ok((socket, _))) = asupersync::time::timeout(
                    cx.now(),
                    Duration::from_millis(20),
                    tls_listener.accept(),
                )
                .await
                else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let _ = cx.spawn(move |_| async move {
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let Ok(mut plain) =
                        asupersync::net::TcpStream::connect(upstream_addr).await
                    else {
                        return;
                    };
                    let _ = Box::pin(asupersync::io::copy_bidirectional(&mut tls, &mut plain))
                        .await;
                });
            }
            let _ = operator.begin_drain();
            let _ = http_task.join(&cx).await;
        });
    });

    struct ServerGuard {
        cx: fastmcp_rust::Cx,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for ServerGuard {
        fn drop(&mut self) {
            self.cx.set_cancel_requested(true);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    let (tls_addr, server_cx) = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("TLS server started");
    let mut server_guard = ServerGuard {
        cx: server_cx,
        thread: Some(server_thread),
    };
    let endpoint = CanonicalHttpUrl::parse(&format!("https://{tls_addr}/mcp"))
        .expect("canonical loopback HTTPS endpoint");

    let client_rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("client reactor"))
        .blocking_threads(0, 4)
        .build()
        .expect("client runtime");
    client_rt.block_on(async {
        let cx = fastmcp_rust::Cx::current().expect("client runtime Cx");

        // PLANTED NEGATIVE 3 (RH-5): omitting the private root CA refuses the
        // untrusted loopback TLS server fail-closed.
        let untrusted = ClientBuilder::new()
            .subscription_timeout_policy(sub_policy)
            .application_retry_config(0, 10)
            .connect_http_with_cx(&cx, endpoint.clone())
            .await;
        assert!(
            untrusted.is_err(),
            "client without private-CA root must refuse untrusted loopback TLS server"
        );

        // POSITIVE: configuring the exact private CA root connects over TLS and
        // invokes `tls_ping` through `fastmcp_rust::modern::ClientBuilder` alone.
        let mut client = ClientBuilder::new()
            .subscription_timeout_policy(sub_policy)
            .application_retry_config(1, 10)
            .http_resource_root_certificate(endpoint.clone(), root)
            .expect("bind private CA root for loopback endpoint")
            .connect_http_with_cx(&cx, endpoint)
            .await
            .expect("modern client with private-CA root must connect over loopback TLS");
        let cancel = McpRequestCancellation::new();
        let result = client
            .call_tool_with_cancellation(&cx, &cancel, "tls_ping", json!({}))
            .await
            .expect("tls_ping over private-CA loopback TLS must succeed");
        assert!(!result.is_error);
        assert_eq!(
            serde_json::to_value(result).expect("serialize result")["content"][0]["text"],
            "pong-tls"
        );
    });

    server_guard.cx.set_cancel_requested(true);
    server_guard
        .thread
        .take()
        .expect("server handle")
        .join()
        .expect("TLS server thread settled cleanly");
}
