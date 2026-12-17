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

        fn call(
            &self,
            _ctx: &McpContext,
            _arguments: serde_json::Value,
        ) -> McpResult<Vec<Content>> {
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
    let sub_policy =
        SubscriptionTimeoutPolicy::new(Duration::from_secs(15), Duration::from_mins(5))
            .expect("valid subscription timeout policy");

    // PLANTED NEGATIVE 1 (RH-5): cleartext http:// root-cert binding is rejected.
    let cleartext = CanonicalHttpUrl::parse("http://127.0.0.1:8080/mcp").unwrap();
    assert!(
        matches!(
            ClientBuilder::new().http_resource_root_certificate(cleartext.clone(), root.clone()),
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
        let _legacy_ok =
            fastmcp_rust::legacy_2024::ClientBuilder::new().application_retry_config(1, 10);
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
                    let Ok(mut plain) = asupersync::net::TcpStream::connect(upstream_addr).await
                    else {
                        return;
                    };
                    let _ =
                        Box::pin(asupersync::io::copy_bidirectional(&mut tls, &mut plain)).await;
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

/// Live consumer-position proof for the newly wired facade methods:
/// `ServerBuilder::build_http_endpoint`, `Server::into_http_endpoint`,
/// `Server::stats` / `Server::stats_collector`, `Server::terminate_subscription_streams`,
/// and `modern::HttpClient::set_outbound_trace_context` / `outbound_trace_context`,
/// including `ServerHttpEndpoint::handle_secured_async` and RH-5 planted negatives.
#[test]
fn facade_server_http_endpoint_stats_subscriptions_and_trace_context_closure() {
    use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
    use fastmcp_rust::http_admission::HttpEndpointConfig;
    use fastmcp_rust::http_admission::security::endpoint::SecuredHttpEndpointError;
    use fastmcp_rust::modern::{
        ClientBuilder, OutboundTracePolicy, ServerBuilder, ServerHttpEndpoint,
        ServerHttpEndpointError, ServerStats, StatsSnapshot, SubscriptionFilter, ToolHandler,
        TraceContext, TraceEndpoint, TracePropagationRule, TraceTransport,
    };
    use fastmcp_rust::{
        Content, FINAL_PROTOCOL_VERSION, HttpAdmissionLimits, HttpMethod, HttpRequest,
        HttpSecurityPolicy, HttpServerConfig, HttpStatus, McpContext, McpRequestCancellation,
        McpResult, OperatorSnapshotSource, RequestId, Tool, json,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct EndpointTraceEchoTool {
        invocations: Arc<AtomicUsize>,
    }

    impl ToolHandler for EndpointTraceEchoTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "endpoint_echo".to_owned(),
                description: Some("echoes payload and inbound traceparent".to_owned()),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(&self, ctx: &McpContext, _arguments: serde_json::Value) -> McpResult<Vec<Content>> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            let traceparent = ctx.trace_context().traceparent().unwrap_or("none");
            Ok(vec![Content::Text {
                text: format!("endpoint-ok:{traceparent}"),
            }])
        }
    }

    // 1. Server::stats() / stats_collector() + without_stats() planted negative (RH-5).
    let stats_server = ServerBuilder::new("facade-stats", "1.0.0").build();
    let initial_snapshot: StatsSnapshot = stats_server
        .stats()
        .expect("default modern::Server must expose StatsSnapshot");
    let collector: &ServerStats = stats_server
        .stats_collector()
        .expect("default modern::Server must expose ServerStats");
    assert_eq!(
        initial_snapshot.total_requests,
        collector.snapshot().total_requests
    );
    let no_stats_server = ServerBuilder::new("facade-no-stats", "1.0.0")
        .without_stats()
        .build();
    assert!(
        no_stats_server.stats().is_none() && no_stats_server.stats_collector().is_none(),
        "without_stats() must withhold both stats() and stats_collector()"
    );

    // 2. Server::terminate_subscription_streams() lifecycle control.
    let sub_handle = stats_server
        .open_subscription_listen(
            RequestId::Number(1),
            SubscriptionFilter {
                tools_list_changed: Some(true),
                ..SubscriptionFilter::default()
            },
            Arc::new(|_| {}),
        )
        .expect("open in-process subscription");
    assert_eq!(
        stats_server.terminate_subscription_streams(),
        1,
        "terminate_subscription_streams must terminate the live listener"
    );
    drop(sub_handle);
    assert_eq!(
        stats_server.terminate_subscription_streams(),
        0,
        "second terminate_subscription_streams must observe zero remaining listeners"
    );

    // Unconditional ModernOnly planted negative (RH-5) for build_http_endpoint:
    // zero subscription keepalive interval must fail closed with InvalidConfiguration.
    let mut bad_modern_cfg = HttpServerConfig::new();
    bad_modern_cfg.subscription_keepalive_interval = Some(Duration::ZERO);
    let bad_modern_ep: ServerHttpEndpointError =
        ServerBuilder::new("modern-bad-keepalive", "1.0.0")
            .http_config(bad_modern_cfg)
            .build_http_endpoint()
            .err()
            .expect("zero subscription keepalive interval must fail closed");
    assert!(matches!(
        bad_modern_ep,
        ServerHttpEndpointError::InvalidConfiguration(_)
    ));

    // 3. Dual-era stats + build_http_endpoint / into_http_endpoint + planted negative (RH-5).
    #[cfg(feature = "legacy-2024-11-05")]
    {
        let auto_srv = fastmcp_rust::auto::ServerBuilder::new("auto-ep", "1.0.0").build();
        assert!(auto_srv.stats().is_some() && auto_srv.stats_collector().is_some());
        assert_eq!(auto_srv.terminate_subscription_streams(), 0);
        let _: ServerHttpEndpoint = auto_srv
            .into_http_endpoint("http://127.0.0.1")
            .expect("auto::Server::into_http_endpoint succeeds for valid plain HTTP origin");

        let auto_no_stats = fastmcp_rust::auto::ServerBuilder::new("auto-no-stats", "1.0.0")
            .without_stats()
            .build();
        assert!(auto_no_stats.stats().is_none());

        let bad_auto_origin: ServerHttpEndpointError =
            fastmcp_rust::auto::ServerBuilder::new("auto-bad", "1.0.0")
                .build_http_endpoint("https://not-plain-http.example")
                .err()
                .expect("non-plain-HTTP legacy_origin must fail closed");
        assert!(matches!(
            bad_auto_origin,
            ServerHttpEndpointError::InvalidConfiguration(_)
        ));

        let legacy_srv =
            fastmcp_rust::legacy_2024::ServerBuilder::new("legacy-ep", "1.0.0").build();
        assert!(legacy_srv.stats().is_some() && legacy_srv.stats_collector().is_some());
        let _: ServerHttpEndpoint = legacy_srv
            .into_http_endpoint("http://127.0.0.1")
            .expect("legacy_2024::Server::into_http_endpoint succeeds");
        let _: ServerHttpEndpoint =
            fastmcp_rust::legacy_2024::ServerBuilder::new("legacy-ep-2", "1.0.0")
                .build_http_endpoint("http://127.0.0.1")
                .expect("legacy_2024::ServerBuilder::build_http_endpoint succeeds");
    }

    // 4. modern::ServerBuilder::build_http_endpoint + handle_secured_async + RH-5 negatives.
    let endpoint_invocations = Arc::new(AtomicUsize::new(0));
    let mut endpoint_http_cfg = HttpServerConfig::new();
    endpoint_http_cfg.handler_config.allow_cors = true;
    endpoint_http_cfg.handler_config.cors_origins = vec!["https://app.example".to_owned()];
    let endpoint: ServerHttpEndpoint = ServerBuilder::new("facade-http-ep", "1.0.0")
        .http_config(endpoint_http_cfg)
        .tool(EndpointTraceEchoTool {
            invocations: Arc::clone(&endpoint_invocations),
        })
        .build_http_endpoint()
        .expect("modern::ServerBuilder::build_http_endpoint succeeds");

    let admission_limits =
        HttpAdmissionLimits::new(64, 16 * 1024, 1024 * 1024).expect("valid admission limits");
    let security_policy = HttpSecurityPolicy::new(
        HttpEndpointConfig::new("/mcp", admission_limits).expect("valid /mcp path"),
        "https://127.0.0.1:8443",
        vec!["https://app.example".to_owned()],
    )
    .expect("valid HttpSecurityPolicy");
    let mismatched_policy = HttpSecurityPolicy::new(
        HttpEndpointConfig::new("/other", admission_limits).expect("valid /other path"),
        "https://127.0.0.1:8443",
        vec![],
    )
    .expect("valid mismatched HttpSecurityPolicy");

    let make_post = |host: &str,
                     origin: Option<&str>,
                     method: &str,
                     name: Option<&str>,
                     body: serde_json::Value| {
        let mut req = HttpRequest::new(HttpMethod::Post, "/mcp")
            .with_header("host", host)
            .with_header("content-type", "application/json")
            .with_header("accept", "application/json")
            .with_header("mcp-protocol-version", FINAL_PROTOCOL_VERSION)
            .with_header("mcp-method", method)
            .with_body(serde_json::to_vec(&body).expect("encode JSON-RPC body"));
        if let Some(origin) = origin {
            req = req.with_header("origin", origin);
        }
        if let Some(name) = name {
            req = req.with_header("mcp-name", name);
        }
        req
    };

    let rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("reactor"))
        .blocking_threads(0, 4)
        .build()
        .expect("runtime");
    rt.block_on(async {
        let cx = fastmcp_rust::Cx::current().expect("runtime Cx");

        let discover_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": FINAL_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });
        let discover_res = endpoint
            .handle_secured_async(
                &cx,
                &security_policy,
                make_post(
                    "127.0.0.1:8443",
                    Some("https://app.example"),
                    "server/discover",
                    None,
                    discover_body,
                ),
            )
            .await
            .expect("secured server/discover must succeed");
        assert_eq!(discover_res.response().status, HttpStatus::OK);
        assert_eq!(
            discover_res
                .response()
                .headers
                .get("access-control-allow-origin")
                .map(String::as_str),
            Some("https://app.example")
        );

        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "endpoint_echo",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": FINAL_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });

        // POSITIVE: authorized Host + Origin dispatches the tool.
        let ok_call = endpoint
            .handle_secured_async(
                &cx,
                &security_policy,
                make_post(
                    "127.0.0.1:8443",
                    Some("https://app.example"),
                    "tools/call",
                    Some("endpoint_echo"),
                    call_body.clone(),
                ),
            )
            .await
            .expect("secured tools/call must succeed");
        assert_eq!(ok_call.response().status, HttpStatus::OK);
        let ok_json: serde_json::Value =
            serde_json::from_slice(&ok_call.response().body).expect("JSON-RPC response");
        assert_eq!(ok_json["result"]["content"][0]["text"], "endpoint-ok:none");
        assert_eq!(endpoint_invocations.load(Ordering::SeqCst), 1);

        // PLANTED NEGATIVE 1 (RH-5): wrong Host rejected with 403 and zero tool execution.
        let bad_host = endpoint
            .handle_secured_async(
                &cx,
                &security_policy,
                make_post(
                    "evil.example:8443",
                    Some("https://app.example"),
                    "tools/call",
                    Some("endpoint_echo"),
                    call_body.clone(),
                ),
            )
            .await
            .expect("wrong Host returns immediate 403 response");
        assert_eq!(bad_host.response().status, HttpStatus::FORBIDDEN);
        assert_eq!(endpoint_invocations.load(Ordering::SeqCst), 1);

        // PLANTED NEGATIVE 2 (RH-5): disallowed Origin rejected with 403 and zero tool execution.
        let bad_origin = endpoint
            .handle_secured_async(
                &cx,
                &security_policy,
                make_post(
                    "127.0.0.1:8443",
                    Some("https://evil.example"),
                    "tools/call",
                    Some("endpoint_echo"),
                    call_body.clone(),
                ),
            )
            .await
            .expect("disallowed Origin returns immediate 403 response");
        assert_eq!(bad_origin.response().status, HttpStatus::FORBIDDEN);
        assert_eq!(endpoint_invocations.load(Ordering::SeqCst), 1);

        // PLANTED NEGATIVE 3 (RH-5): mismatched policy route returns PolicyRouteMismatch.
        let route_err = endpoint
            .handle_secured_async(
                &cx,
                &mismatched_policy,
                make_post(
                    "127.0.0.1:8443",
                    None,
                    "tools/call",
                    Some("endpoint_echo"),
                    call_body,
                ),
            )
            .await
            .err()
            .expect("mismatched route must fail with PolicyRouteMismatch");
        assert_eq!(route_err, SecuredHttpEndpointError::PolicyRouteMismatch);

        // PLANTED NEGATIVE 4 (RH-5): modern::Server::into_http_endpoint rejects legacy GET /sse
        // even when `legacy-2024-11-05` is compiled in.
        #[cfg(feature = "legacy-2024-11-05")]
        {
            use fastmcp_rust::ServerHttpEndpointResponse;

            let modern_only_ep = ServerBuilder::new("modern-only-ep", "1.0.0")
                .build()
                .into_http_endpoint()
                .expect("modern::Server::into_http_endpoint succeeds");
            let mut session = modern_only_ep.open_session(&cx).expect("open session");
            let legacy_get = HttpRequest::new(HttpMethod::Get, "/sse")
                .with_header("accept", "text/event-stream");
            let legacy_resp = session
                .handle_async(&cx, legacy_get)
                .await
                .expect("legacy GET returns immediate rejection");
            let ServerHttpEndpointResponse::Immediate(resp) = legacy_resp else {
                panic!("ModernOnly endpoint must never open a LegacySse stream");
            };
            assert_ne!(resp.status, HttpStatus::OK);
            session.close(&cx).await;
        }
    });

    // 5. modern::HttpClient::set_outbound_trace_context / outbound_trace_context live HTTP proof
    //    + wrong-transport planted negative (RH-5).
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let http_invocations = Arc::new(AtomicUsize::new(0));
    let tool_counter = Arc::clone(&http_invocations);
    let server_thread = std::thread::spawn(move || {
        let rt = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().expect("http server reactor"))
            .blocking_threads(0, 4)
            .build()
            .expect("http server runtime");
        rt.block_on(async move {
            let cx = fastmcp_rust::Cx::current().expect("http server Cx");
            let bound = ServerBuilder::new("facade-trace-server", "1.0.0")
                .http_config(HttpServerConfig::new().max_connections(4))
                .tool(EndpointTraceEchoTool {
                    invocations: tool_counter,
                })
                .build()
                .bind_http(&cx, "127.0.0.1:0")
                .await
                .expect("bind loopback HTTP server");
            let addr = bound.local_addr().expect("HTTP local addr");
            let operator = bound.operator_handle();
            let serve_cx = cx.clone();
            let mut serve_task = cx
                .spawn(move |_| async move { bound.serve(&serve_cx).await })
                .expect("spawn HTTP serve");
            let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !operator
                .operator_snapshot()
                .is_ok_and(|snap| snap.lifecycle() == fastmcp_rust::OperatorLifecycle::Running)
            {
                assert!(std::time::Instant::now() < ready_deadline);
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            let _ = ready_tx.send((addr, cx.clone()));
            while cx.checkpoint().is_ok() {
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
            let _ = operator.begin_drain();
            let _ = serve_task.join(&cx).await;
        });
    });

    struct HttpTraceServerGuard {
        cx: fastmcp_rust::Cx,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for HttpTraceServerGuard {
        fn drop(&mut self) {
            self.cx.set_cancel_requested(true);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    let (addr, server_cx) = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("HTTP server ready");
    let mut http_guard = HttpTraceServerGuard {
        cx: server_cx,
        thread: Some(server_thread),
    };
    let endpoint_url = CanonicalHttpUrl::parse(&format!("http://{addr}/mcp")).expect("HTTP URL");

    let client_rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("client reactor"))
        .blocking_threads(0, 4)
        .build()
        .expect("client runtime");
    client_rt.block_on(async {
        let cx = fastmcp_rust::Cx::current().expect("client Cx");
        let mut client = ClientBuilder::new()
            .connect_http_with_cx(&cx, endpoint_url.clone())
            .await
            .expect("connect modern::HttpClient over loopback HTTP");
        assert!(client.outbound_trace_context().is_none());

        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let inbound_trace =
            TraceContext::try_from_fields(Some(traceparent), None, None).expect("valid trace");
        let src = TraceEndpoint::local(TraceTransport::Stdio, "cli-agent", "acme", "prod")
            .expect("source endpoint");
        let dst =
            TraceEndpoint::network(TraceTransport::Http, endpoint_url.as_str(), "acme", "prod")
                .expect("HTTP destination endpoint");
        let policy = OutboundTracePolicy::new(7)
            .expect("trace policy")
            .with_rule(TracePropagationRule::new(src.clone(), dst.clone()).with_traceparent())
            .expect("add HTTP trace rule");
        let http_decision = policy.evaluate(&src, &dst, &inbound_trace, FINAL_PROTOCOL_VERSION);

        // POSITIVE: install HTTP trace decision and prove wire propagation to server ctx.
        client
            .set_outbound_trace_context(Some(http_decision))
            .expect("install HTTP trace decision");
        assert_eq!(
            client
                .outbound_trace_context()
                .expect("trace context present")
                .revision(),
            7
        );
        let cancel = McpRequestCancellation::new();
        let res = client
            .call_tool_with_cancellation(&cx, &cancel, "endpoint_echo", json!({}))
            .await
            .expect("traced tools/call succeeds");
        assert_eq!(
            serde_json::to_value(res).expect("serialize")["content"][0]["text"],
            format!("endpoint-ok:{traceparent}")
        );

        // PLANTED NEGATIVE 5 (RH-5): Stdio-targeted trace decision is rejected by
        // modern::HttpClient and leaves the active HTTP decision intact.
        let wrong_dst = TraceEndpoint::local(TraceTransport::Stdio, "other-stdio", "acme", "prod")
            .expect("stdio destination");
        let wrong_policy = OutboundTracePolicy::new(8)
            .expect("wrong trace policy")
            .with_rule(TracePropagationRule::new(src.clone(), wrong_dst.clone()).with_traceparent())
            .expect("add stdio rule");
        let wrong_decision =
            wrong_policy.evaluate(&src, &wrong_dst, &inbound_trace, FINAL_PROTOCOL_VERSION);
        assert!(
            client
                .set_outbound_trace_context(Some(wrong_decision))
                .is_err(),
            "HTTP client must reject a Stdio-targeted OutboundTraceDecision"
        );
        assert_eq!(
            client
                .outbound_trace_context()
                .expect("prior decision must remain intact after rejected update")
                .revision(),
            7
        );
    });

    http_guard.cx.set_cancel_requested(true);
    http_guard
        .thread
        .take()
        .expect("HTTP server handle")
        .join()
        .expect("HTTP server thread settled");
}

/// First live end-to-end client-to-server proof of `EnterpriseAuthProvider` +
/// `JwtResourceVerifier` behind native `modern::Server::bind_secured_https`,
/// strictly using `fastmcp_rust` public APIs, with four RH-5 planted negatives:
/// missing enterprise overlay, non-empty enterprise overlay, wrong-audience JWT,
/// and live server-side `EnterpriseResourcePolicy::revoke()`.
#[cfg(feature = "enterprise-auth")]
#[test]
fn facade_enterprise_auth_provider_end_to_end_over_live_secured_https() {
    use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
    use fastmcp_rust::http_admission::HttpEndpointConfig;
    use fastmcp_rust::modern::providers::{JwtResourcePolicy, JwtResourceVerifier};
    use fastmcp_rust::modern::{
        ClientBuilder, ClientCapabilities, ENTERPRISE_AUTHORIZATION_EXTENSION_ID,
        EnterpriseResourceConfiguration, EnterpriseResourcePolicy, OutboundTracePolicy,
        ServerBuilder, ToolHandler, TraceContext, TraceEndpoint, TracePropagationRule,
        TraceTransport,
    };
    use fastmcp_rust::tls::{Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder};
    use fastmcp_rust::{
        BoundBearerCredential, CanonicalResourceId, CanonicalResourceIdPolicy, Content,
        FINAL_PROTOCOL_VERSION, HttpAdmissionLimits, HttpSecurityPolicy, HttpServerConfig,
        McpContext, McpRequestCancellation, McpResult, OperatorSnapshotSource, Tool, json,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    // TEST ONLY. Private 2020-2049 ECDSA test CA + localhost/127.0.0.1 leaf.
    const ROOT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";
    const LEAF_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBjjCCATSgAwIBAgICA+owCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABPPKylLna9VpWAlpshHBhSsQHNOv3BaEGX4HSBhHiBVel0ce+qfHF15O\n0T63Zlp7TtxlMdEY+rPpgioSFDQVadijYzBhMAwGA1UdEwEB/wQCMAAwLAYDVR0R\nBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQM\nMAoGCCsGAQUFBwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA\n6qrAr2qp/t6K62T9Et2mUU/zfd4kJb+ekyoAim1yTFcCICb6SdVY2fg15/SXf0vE\nIvYelqtTk8FQInCEcIxvfF3m\n-----END CERTIFICATE-----\n";
    const KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcCe44IBKhbw+D/s7\nBjDHOOV0g+EoxFno7VJGKhJeer2hRANCAATzyspS52vVaVgJabIRwYUrEBzTr9wW\nhBl+B0gYR4gVXpdHHvqnxxdeTtE+t2Zae07cZTHRGPqz6YIqEhQ0FWnY\n-----END PRIVATE KEY-----\n";

    // Public test-only RSA keypair (PKCS#8 DER base64 + modulus). Never issue real tokens.
    const TEST_RSA_PKCS8_B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3wxLvB3SX9fKLLBY8rXXENHK3d78DfxpG7Uq1q9RbtvOHs2m/iU4p0xqHeD35ZG4FGXdzhQWtfp4ydwdqd098z5JHMWyR5naVmF37sykkkNSyBKA6eRYfurtlep9GVlrjpTbqEvo6777nSL9Ozq6hUzU4fPdmk8U1yZ/prSbiDbUcH8HgrgoOHfBM0vg9bM8EVtpKJtwjc1sAfG96k2TEB5tRSCaolhkpMpXdHF6zCZukHvK1DrLVpUvYlgrPfIfucb/8Ws4WxNMOg7M36actazuged0lVpNpbRNHIg+Wss+wUsRKgXhDCAlmWivcyhoLM+Jj5dnWZpeqNE4J6cXBAgMBAAECgf9ofHL3lrWk8iPHHnpGZhrgRTI1P9FMm6jFS4d/ZQSKYax3LHyke94FyhL7lFMoywIDxEc3WBuyWpx49VUyJET+Ish50pB5JSGoTcqio2xxbiiCUD8LAG6j+/kx6ldGFzP23Koszj2Z5VgXCjY9CSgicr2AMQ47NSqdOtfCdsH1Jf4A2D8U6sLFR1FDKZVie5SiZC41/91897QyySDdxEO2bbxb4ZA47EBF+dfQyEXtXDJ34oBrncVepELv9B5hWu+Z4Uf5DK78Ww8NiU1U+bLVIL5yreK/UaHgVgEJQepTKAzTr4OMT0ZXTAZT5OfoMKmWbq6iQ5mukU8rLUg1xLECgYEA8g2q98V+XvyZQ5kFI/Skj6bxwbRw+mr0SbrWoCSP0VOV4gQ5ED7VnPwGFW8GPR3nqA4Rdx9qul7kttHQnEpbYgk4A2NTRzgqWeu0dfOS2+u+UB44SstamiZfxbNKzLHayJzPMZSZMq2fJhNs8FQtGa3ES3qRJavSOtB34meI4HECgYEAwlmY9AEthueuEaU4ZDHNeYaNwv+TO8QAixl6lj2vztTmVAAFOL7aXNWb+WCQ3SyyDkSty/Kk19e+e5s496keZLxUbyTsboP2LTu0H+45gIUkDAVp/ACXK5dOJT4Vj3jjPUuY9R3CxXvIUEDuzN2hmxTVOq7y53u71sYx5mRn4lECgYEAmNq8vp7/AKjveFqnfl89lGHOhY6XUew8vFq6soKkN4JbQlF8X5/ucaZNiTeFbw71fZD0wo8abPsD39d7r1bdgnlj3+/XZUA4rnREj7/zW+HxWtLapZDpdDMLg+OHNuCR0uIDjcHTRMeTmw3lW5csq+yp6yhJhMqOhgmjy1uqemECgYEAtNeWQYZPDLbL/FNW87R709bmVkpmgDhToRtmPCLOUpE8eXFDapf8rGF/rz6xzXxnemthpOL1jHqOHopDKgBN7cJodrtO3U8hZNmnNAcBrps0/ZKUGg+ams9BwdnRSh1cpY6Ql5THxeb2b+bbzfl1BM8P0nk0QT2bfbASgqVvHOECgYEA2D+89N+YGmI052k8Ow/QBjB/IBhO90syi3TvinbK4B2Y1wQDqt7f50lPvWzoUYFH0cq8RlroCou71gkiBxFnd7BFHVDFuyA24o7sPctQ322KMty/eSHXwQugJRRylNBXFvJXrIhfdiV+OvZ9NVXTESeVT0x5eGAI+1QTdjZCKiQ=";
    const TEST_RSA_MODULUS: &str = "t8MS7wd0l_XyiywWPK11xDRyt3e_A38aRu1KtavUW7bzh7Npv4lOKdMah3g9-WRuBRl3c4UFrX6eMncHandPfM-SRzFskeZ2lZhd-7MpJJDUsgSgOnkWH7q7ZXqfRlZa46U26hL6Ou--50i_Ts6uoVM1OHz3ZpPFNcmf6a0m4g21HB_B4K4KDh3wTNL4PWzPBFbaSibcI3NbAHxvepNkxAebUUgmqJYZKTKV3RxeswmbpB7ytQ6y1aVL2JYKz3yH7nG__FrOFsTTDoOzN-mnLWs7oHndJVaTaW0TRyIPlrLPsFLESoF4QwgJZlor3MoaCzPiY-XZ1maXqjROCenFwQ";

    fn b64_decode(input: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity((input.len() * 3) / 4);
        let mut acc: u32 = 0;
        let mut bits: u8 = 0;
        for byte in input.bytes() {
            let val = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => break,
                _ => continue,
            };
            acc = (acc << 6) | u32::from(val);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xff).expect("masked byte"));
            }
        }
        out
    }

    fn b64url_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
        for chunk in input.chunks(3) {
            let b0 = usize::from(chunk[0]);
            let b1 = chunk.get(1).copied().map_or(0, usize::from);
            let b2 = chunk.get(2).copied().map_or(0, usize::from);
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(char::from(TABLE[(triple >> 18) & 0x3f]));
            out.push(char::from(TABLE[(triple >> 12) & 0x3f]));
            if chunk.len() > 1 {
                out.push(char::from(TABLE[(triple >> 6) & 0x3f]));
            }
            if chunk.len() > 2 {
                out.push(char::from(TABLE[triple & 0x3f]));
            }
        }
        out
    }

    fn sign_rs256_jwt(
        issuer: &str,
        audience: &str,
        subject: &str,
        scope: &str,
        jti: &str,
    ) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_secs();
        let header = serde_json::to_vec(&json!({
            "alg": "RS256",
            "kid": "ent-key-1",
            "typ": "at+jwt"
        }))
        .expect("encode header");
        let claims = serde_json::to_vec(&json!({
            "iss": issuer,
            "aud": audience,
            "sub": subject,
            "client_id": "enterprise-client-1",
            "iat": now - 10,
            "exp": now + 120,
            "jti": jti,
            "scope": scope
        }))
        .expect("encode claims");
        let signing_input = format!("{}.{}", b64url_encode(&header), b64url_encode(&claims));
        let key =
            RsaKeyPair::from_pkcs8(&b64_decode(TEST_RSA_PKCS8_B64)).expect("parse test RSA PKCS#8");
        let mut signature = vec![0_u8; key.public().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut signature,
        )
        .expect("sign RS256 JWT");
        format!("{signing_input}.{}", b64url_encode(&signature))
    }

    struct WhoAmITool {
        invocations: Arc<AtomicUsize>,
    }

    impl ToolHandler for WhoAmITool {
        fn definition(&self) -> Tool {
            Tool {
                name: "whoami".to_owned(),
                description: Some(
                    "returns authenticated enterprise principal and trace".to_owned(),
                ),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(&self, ctx: &McpContext, _arguments: serde_json::Value) -> McpResult<Vec<Content>> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            let auth = ctx
                .auth()
                .expect("EnterpriseAuthProvider must populate AuthContext");
            let payload = json!({
                "subject": auth.subject,
                "scopes": auth.scopes,
                "traceparent": ctx.trace_context().traceparent(),
            });
            Ok(vec![Content::Text {
                text: payload.to_string(),
            }])
        }
    }

    const RAS_ISSUER: &str = "https://ras.enterprise.example";
    const IDP_ISSUER: &str = "https://idp.enterprise.example";
    let idp_doc = serde_json::to_vec(&json!({
        "issuer": IDP_ISSUER,
        "token_endpoint": "https://idp.enterprise.example/token",
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
        "identity_chaining_requested_token_types_supported": ["urn:ietf:params:oauth:token-type:id-jag"]
    }))
    .expect("idp metadata");
    let ras_doc = serde_json::to_vec(&json!({
        "issuer": RAS_ISSUER,
        "token_endpoint": "https://ras.enterprise.example/token",
        "authorization_grant_profiles_supported": ["urn:ietf:params:oauth:grant-profile:id-jag"],
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    }))
    .expect("ras metadata");
    let ras_jwks = serde_json::to_vec(&json!({
        "keys": [{
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": "ent-key-1",
            "n": TEST_RSA_MODULUS,
            "e": "AQAB"
        }]
    }))
    .expect("ras jwks");

    let invocations = Arc::new(AtomicUsize::new(0));
    let tool_invocations = Arc::clone(&invocations);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (revoke_tx, revoke_rx) = std::sync::mpsc::channel::<()>();
    let (revoked_tx, revoked_rx) = std::sync::mpsc::channel::<()>();

    let server_thread = std::thread::spawn(move || {
        let rt = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().expect("enterprise server reactor"))
            .blocking_threads(0, 4)
            .build()
            .expect("enterprise server runtime");
        rt.block_on(async move {
            let cx = fastmcp_rust::Cx::current().expect("enterprise server Cx");
            let mut bound = None;
            let mut enterprise_owner = None;
            let mut bound_endpoint = None;
            for _ in 0..8 {
                let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
                let port = probe.local_addr().expect("probe local_addr").port();
                drop(probe);

                let origin = format!("https://127.0.0.1:{port}");
                let resource_url = CanonicalHttpUrl::parse(&format!("{origin}/mcp"))
                    .expect("canonical loopback HTTPS resource");
                let resource_id = CanonicalResourceId::parse_for_endpoint(
                    resource_url.as_str(),
                    &resource_url,
                    CanonicalResourceIdPolicy::default(),
                )
                .expect("canonical resource id");
                let deadline = std::time::Instant::now() + Duration::from_mins(2);
                let owner = EnterpriseResourcePolicy::new(
                    EnterpriseResourceConfiguration {
                        idp_issuer: IDP_ISSUER.to_owned(),
                        idp_token_endpoint: "https://idp.enterprise.example/token".to_owned(),
                        resource_as_issuer: RAS_ISSUER.to_owned(),
                        resource_as_token_endpoint: "https://ras.enterprise.example/token"
                            .to_owned(),
                        resource: resource_id,
                        policy_generation: 1,
                        idp_metadata_generation: 1,
                        resource_as_metadata_generation: 1,
                    },
                    &idp_doc,
                    &ras_doc,
                    deadline,
                    deadline,
                )
                .expect("EnterpriseResourcePolicy::new");
                let jwt_verifier = JwtResourceVerifier::new(
                    JwtResourcePolicy::new(
                        RAS_ISSUER,
                        resource_url.as_str(),
                        Duration::from_secs(3600),
                        Duration::ZERO,
                    )
                    .expect("JwtResourcePolicy::new"),
                    &ras_jwks,
                )
                .expect("JwtResourceVerifier::new");
                let auth_provider = owner.provider(jwt_verifier).expect("owner.provider");
                let admission_limits = HttpAdmissionLimits::new(64, 16 * 1024, 1024 * 1024)
                    .expect("valid admission limits");
                let security_policy = HttpSecurityPolicy::new(
                    HttpEndpointConfig::new("/mcp", admission_limits).expect("valid /mcp endpoint"),
                    &origin,
                    vec![],
                )
                .expect("HttpSecurityPolicy::new");
                let acceptor = TlsAcceptorBuilder::new(
                    CertificateChain::from_pem(LEAF_PEM).expect("leaf PEM"),
                    PrivateKey::from_pem(KEY_PEM).expect("key PEM"),
                )
                .alpn_protocols(vec![b"http/1.1".to_vec()])
                .build()
                .expect("TlsAcceptorBuilder::build");

                let server = ServerBuilder::new("facade-enterprise-https", "1.0.0")
                    .http_config(HttpServerConfig::new().max_connections(8))
                    .auth_provider(auth_provider)
                    .tool(WhoAmITool {
                        invocations: Arc::clone(&tool_invocations),
                    })
                    .build();
                if let Ok(secured) = server
                    .bind_secured_https(&cx, format!("127.0.0.1:{port}"), security_policy, acceptor)
                    .await
                {
                    assert!(secured.is_https());
                    bound = Some(secured);
                    enterprise_owner = Some(owner);
                    bound_endpoint = Some(resource_url);
                    break;
                }
            }
            let secured = bound.expect("bind_secured_https on ephemeral loopback port");
            let owner = enterprise_owner.expect("EnterpriseResourcePolicy owner");
            let resource_url = bound_endpoint.expect("bound HTTPS endpoint");
            let operator = secured.operator_handle();
            let serve_cx = cx.clone();
            let mut serve_task = cx
                .spawn(move |_| async move { secured.serve(&serve_cx).await })
                .expect("spawn secured HTTPS server");

            let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !operator
                .operator_snapshot()
                .is_ok_and(|snap| snap.lifecycle() == fastmcp_rust::OperatorLifecycle::Running)
            {
                assert!(
                    std::time::Instant::now() < ready_deadline,
                    "secured HTTPS server did not reach Running"
                );
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            let _ = ready_tx.send((resource_url, cx.clone()));

            while cx.checkpoint().is_ok() {
                if revoke_rx.try_recv().is_ok() {
                    owner.revoke();
                    let _ = revoked_tx.send(());
                }
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            let _ = operator.begin_drain();
            let _ = serve_task.join(&cx).await;
        });
    });

    struct EnterpriseServerGuard {
        cx: fastmcp_rust::Cx,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for EnterpriseServerGuard {
        fn drop(&mut self) {
            self.cx.set_cancel_requested(true);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    let (endpoint, server_cx) = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("enterprise HTTPS server started");
    let mut server_guard = EnterpriseServerGuard {
        cx: server_cx,
        thread: Some(server_thread),
    };
    let root = Certificate::from_pem(ROOT_PEM)
        .expect("parse root PEM")
        .remove(0);

    let valid_jwt = sign_rs256_jwt(
        RAS_ISSUER,
        endpoint.as_str(),
        "alice-enterprise",
        "read write",
        "ent-jti-1",
    );
    let wrong_aud_jwt = sign_rs256_jwt(
        RAS_ISSUER,
        "https://other-resource.example/mcp",
        "alice-enterprise",
        "read write",
        "ent-jti-wrong-aud",
    );

    let enterprise_caps = ClientCapabilities {
        extensions: Some(BTreeMap::from([(
            ENTERPRISE_AUTHORIZATION_EXTENSION_ID.to_owned(),
            json!({}),
        )])),
        ..ClientCapabilities::default()
    };
    let non_empty_enterprise_caps = ClientCapabilities {
        extensions: Some(BTreeMap::from([(
            ENTERPRISE_AUTHORIZATION_EXTENSION_ID.to_owned(),
            json!({"enabled": true}),
        )])),
        ..ClientCapabilities::default()
    };

    let client_rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("enterprise client reactor"))
        .blocking_threads(0, 4)
        .build()
        .expect("enterprise client runtime");
    client_rt.block_on(async {
        let cx = fastmcp_rust::Cx::current().expect("enterprise client Cx");

        // PLANTED NEGATIVE 1 (RH-5): identical valid RS256 JWT without the
        // enterprise extension declaration must be refused fail-closed.
        let missing_overlay = ClientBuilder::new()
            .capabilities(ClientCapabilities::default())
            .http_bearer_credential(
                BoundBearerCredential::bind(endpoint.clone(), &valid_jwt).expect("bind JWT"),
            )
            .http_resource_root_certificate(endpoint.clone(), root.clone())
            .expect("bind root CA")
            .connect_http_with_cx(&cx, endpoint.clone())
            .await;
        assert!(
            missing_overlay.is_err(),
            "EnterpriseAuthProvider must reject valid JWT when enterprise extension overlay is absent"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 0);

        // PLANTED NEGATIVE 2 (RH-5): identical valid RS256 JWT with non-empty
        // enterprise extension settings must be refused fail-closed.
        let non_empty_overlay = ClientBuilder::new()
            .capabilities(non_empty_enterprise_caps)
            .http_bearer_credential(
                BoundBearerCredential::bind(endpoint.clone(), &valid_jwt).expect("bind JWT"),
            )
            .http_resource_root_certificate(endpoint.clone(), root.clone())
            .expect("bind root CA")
            .connect_http_with_cx(&cx, endpoint.clone())
            .await;
        assert!(
            non_empty_overlay.is_err(),
            "EnterpriseAuthProvider must reject non-empty enterprise extension settings"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 0);

        // PLANTED NEGATIVE 3 (RH-5): exact enterprise overlay + valid RS256 signature
        // from the same key but wrong `aud` must be refused by JwtResourceVerifier.
        let wrong_aud = ClientBuilder::new()
            .capabilities(enterprise_caps.clone())
            .http_bearer_credential(
                BoundBearerCredential::bind(endpoint.clone(), &wrong_aud_jwt)
                    .expect("bind wrong-aud JWT"),
            )
            .http_resource_root_certificate(endpoint.clone(), root.clone())
            .expect("bind root CA")
            .connect_http_with_cx(&cx, endpoint.clone())
            .await;
        assert!(
            wrong_aud.is_err(),
            "EnterpriseAuthProvider must reject a JWT with mismatched audience"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 0);

        // POSITIVE: valid RS256 RFC 9068 JWT + exact empty enterprise overlay connects
        // over native `bind_secured_https`, propagates W3C traceparent, and delivers
        // verified subject & scopes into the tool handler's AuthContext.
        let mut client = ClientBuilder::new()
            .capabilities(enterprise_caps)
            .http_bearer_credential(
                BoundBearerCredential::bind(endpoint.clone(), &valid_jwt).expect("bind JWT"),
            )
            .http_resource_root_certificate(endpoint.clone(), root)
            .expect("bind root CA")
            .connect_http_with_cx(&cx, endpoint.clone())
            .await
            .expect("valid enterprise client must connect over live secured HTTPS");

        let traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let trace_src =
            TraceEndpoint::local(TraceTransport::Stdio, "ent-caller", "acme", "corp")
                .expect("trace src");
        let trace_dst =
            TraceEndpoint::network(TraceTransport::Http, endpoint.as_str(), "acme", "corp")
                .expect("trace dst");
        let trace_policy = OutboundTracePolicy::new(11)
            .expect("trace policy")
            .with_rule(
                TracePropagationRule::new(trace_src.clone(), trace_dst.clone()).with_traceparent(),
            )
            .expect("trace rule");
        let trace_decision = trace_policy.evaluate(
            &trace_src,
            &trace_dst,
            &TraceContext::try_from_fields(Some(traceparent), None, None).expect("trace"),
            FINAL_PROTOCOL_VERSION,
        );
        client
            .set_outbound_trace_context(Some(trace_decision))
            .expect("install enterprise HTTPS trace context");

        let cancel = McpRequestCancellation::new();
        let result = client
            .call_tool_with_cancellation(&cx, &cancel, "whoami", json!({}))
            .await
            .expect("authorized enterprise tools/call over live HTTPS must succeed");
        assert!(!result.is_error);
        let text = serde_json::to_value(result).expect("serialize")["content"][0]["text"]
            .as_str()
            .expect("whoami text")
            .to_owned();
        let whoami: serde_json::Value = serde_json::from_str(&text).expect("parse whoami JSON");
        assert_eq!(whoami["subject"], "alice-enterprise");
        assert_eq!(whoami["scopes"], json!(["read", "write"]));
        assert_eq!(whoami["traceparent"], traceparent);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);

        // PLANTED NEGATIVE 4 (RH-5): revoking EnterpriseResourcePolicy on the live
        // server immediately rejects the next HTTPS call from the already-connected client.
        revoke_tx.send(()).expect("signal server policy revocation");
        revoked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server confirmed EnterpriseResourcePolicy::revoke()");
        let after_revoke = client
            .call_tool_with_cancellation(&cx, &cancel, "whoami", json!({}))
            .await;
        assert!(
            after_revoke.is_err(),
            "live HTTPS call after EnterpriseResourcePolicy::revoke() must be rejected"
        );
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            1,
            "revoked policy must refuse before invoking the tool handler"
        );
    });

    server_guard.cx.set_cancel_requested(true);
    server_guard
        .thread
        .take()
        .expect("enterprise server handle")
        .join()
        .expect("enterprise HTTPS server thread settled cleanly");
}

/// Live end-to-end consumer-position proof for `ReviewedToolHeaders`,
/// `ToolHeaderDispatchError`, `GatewayToolHeaders`, `modern::http_headers`,
/// `modern::HttpClient::call_tool_with_parameter_headers`,
/// `call_tool_with_reviewed_headers`, `call_tool_with_reviewed_headers_and_cancellation`,
/// and `negotiated_extensions`, with four RH-5 planted negatives.
#[test]
fn facade_modern_http_reviewed_parameter_headers_end_to_end_closure() {
    use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
    use fastmcp_rust::modern::http_headers::{
        NonSensitiveHeaderExposure, ParameterHeaderBinding, ToolSchemaRevision,
    };
    use fastmcp_rust::modern::{
        ClientBuilder, FinalCoreResult, GatewayToolHeaders, MAX_TOOL_HEADER_REQUEST_BYTES,
        ReviewedToolHeaders, ServerBuilder, ToolHandler, ToolHeaderDispatchError,
    };
    use fastmcp_rust::{
        Content, HttpServerConfig, McpContext, McpRequestCancellation, McpResult,
        OperatorSnapshotSource, Tool, json,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const { assert!(MAX_TOOL_HEADER_REQUEST_BYTES > 0) };
    let _: Option<GatewayToolHeaders> = None;

    let schema = json!({
        "type": "object",
        "properties": {
            "region": { "type": "string", "x-mcp-header": "Region" }
        },
        "required": ["region"]
    });
    let server_schema = schema.clone();

    struct RegionLookupTool {
        schema: serde_json::Value,
        invocations: Arc<AtomicUsize>,
    }

    impl ToolHandler for RegionLookupTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "region_lookup".to_owned(),
                description: Some(
                    "looks up region with reviewed Mcp-Param-Region mirror".to_owned(),
                ),
                input_schema: self.schema.clone(),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn header_exposure_reviews(&self) -> Vec<NonSensitiveHeaderExposure> {
            vec![NonSensitiveHeaderExposure::new(
                "region_lookup",
                ToolSchemaRevision::of(&self.schema).expect("bounded schema"),
                ["region"],
            )]
        }

        fn call(&self, _ctx: &McpContext, arguments: serde_json::Value) -> McpResult<Vec<Content>> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            let region = arguments["region"].as_str().unwrap_or("missing");
            Ok(vec![Content::Text {
                text: format!("region:{region}"),
            }])
        }
    }

    let invocations = Arc::new(AtomicUsize::new(0));
    let tool_invocations = Arc::clone(&invocations);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let server_thread = std::thread::spawn(move || {
        let rt = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().expect("header server reactor"))
            .blocking_threads(0, 4)
            .build()
            .expect("header server runtime");
        rt.block_on(async move {
            let cx = fastmcp_rust::Cx::current().expect("header server Cx");
            let bound = ServerBuilder::new("facade-param-headers", "1.0.0")
                .http_config(HttpServerConfig::new().max_connections(4))
                .tool(RegionLookupTool {
                    schema: server_schema,
                    invocations: tool_invocations,
                })
                .build()
                .bind_http(&cx, "127.0.0.1:0")
                .await
                .expect("bind loopback HTTP server");
            let addr = bound.local_addr().expect("HTTP local addr");
            let operator = bound.operator_handle();
            let serve_cx = cx.clone();
            let mut serve_task = cx
                .spawn(move |_| async move { bound.serve(&serve_cx).await })
                .expect("spawn HTTP serve");
            let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !operator
                .operator_snapshot()
                .is_ok_and(|snap| snap.lifecycle() == fastmcp_rust::OperatorLifecycle::Running)
            {
                assert!(std::time::Instant::now() < ready_deadline);
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            let _ = ready_tx.send((addr, cx.clone()));
            while cx.checkpoint().is_ok() {
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
            let _ = operator.begin_drain();
            let _ = serve_task.join(&cx).await;
        });
    });

    struct HeaderServerGuard {
        cx: fastmcp_rust::Cx,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for HeaderServerGuard {
        fn drop(&mut self) {
            self.cx.set_cancel_requested(true);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    let (addr, server_cx) = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("header HTTP server ready");
    let mut guard = HeaderServerGuard {
        cx: server_cx,
        thread: Some(server_thread),
    };
    let endpoint = CanonicalHttpUrl::parse(&format!("http://{addr}/mcp")).expect("loopback URL");

    // PLANTED NEGATIVE 1 (RH-5): ReviewedToolHeaders::new refuses cleartext http://.
    assert_eq!(
        ReviewedToolHeaders::new(endpoint.clone(), "region_lookup", schema.clone(), |_| true).err(),
        Some(ToolHeaderDispatchError::InvalidBinding),
        "ReviewedToolHeaders::new must refuse cleartext HTTP"
    );

    // PLANTED NEGATIVE 2 (RH-5): declining disclosure fails closed with DisclosureDenied.
    assert_eq!(
        ReviewedToolHeaders::new_for_loopback_http(
            endpoint.clone(),
            "region_lookup",
            schema.clone(),
            |_| false,
        )
        .err(),
        Some(ToolHeaderDispatchError::DisclosureDenied),
        "declining disclosure review must fail closed"
    );

    // PLANTED NEGATIVE 3 (RH-5): writeOnly/password field annotated with x-mcp-header
    // fails closed BEFORE invoking the review callback.
    let secret_schema = json!({
        "type": "object",
        "properties": {
            "secret": { "type": "string", "writeOnly": true, "x-mcp-header": "Secret" }
        }
    });
    let mut callback_calls = 0_usize;
    assert!(
        ReviewedToolHeaders::new_for_loopback_http(
            endpoint.clone(),
            "region_lookup",
            secret_schema,
            |_| {
                callback_calls += 1;
                true
            },
        )
        .is_err(),
        "writeOnly field with x-mcp-header must be rejected fail-closed"
    );
    assert_eq!(
        callback_calls, 0,
        "writeOnly rejection must happen before invoking disclosure callback"
    );

    let review = |binding: &ParameterHeaderBinding| binding.header_name() == "Mcp-Param-Region";
    let reviewed = ReviewedToolHeaders::new_for_loopback_http(
        endpoint.clone(),
        "region_lookup",
        schema,
        review,
    )
    .expect("reviewed loopback parameter-header plan succeeds");

    let client_rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("header client reactor"))
        .blocking_threads(0, 4)
        .build()
        .expect("header client runtime");
    client_rt.block_on(async {
        let cx = fastmcp_rust::Cx::current().expect("header client Cx");
        let mut client = ClientBuilder::new()
            .connect_http_with_cx(&cx, endpoint)
            .await
            .expect("connect modern::HttpClient");
        let _ = client.negotiated_extensions();
        let cancel = McpRequestCancellation::new();

        // PLANTED NEGATIVE 4 (RH-5): calling the annotated tool WITHOUT the reviewed
        // Mcp-Param-Region mirror fails closed before invoking the tool handler.
        let unmirrored = client
            .call_tool_with_cancellation(
                &cx,
                &cancel,
                "region_lookup",
                json!({"region": "us-east"}),
            )
            .await;
        assert!(
            unmirrored.is_err(),
            "calling x-mcp-header tool without Mcp-Param-Region header must be refused"
        );
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            0,
            "missing parameter header must fail before tool execution"
        );

        // POSITIVE 1: one-round call_tool_with_parameter_headers succeeds through facade.
        let FinalCoreResult::ToolsCall { result, .. } = client
            .call_tool_with_parameter_headers(
                &cx,
                "region_lookup",
                json!({"region": "us-east"}),
                &reviewed,
                &review,
            )
            .await
            .expect("call_tool_with_parameter_headers must succeed")
        else {
            panic!("expected FinalCoreResult::ToolsCall");
        };
        assert_eq!(
            serde_json::to_value(result.payload).expect("serialize")["content"][0]["text"],
            "region:us-east"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 1);

        // POSITIVE 2: multi-round call_tool_with_reviewed_headers_and_cancellation succeeds.
        let FinalCoreResult::ToolsCall { result, .. } = client
            .call_tool_with_reviewed_headers_and_cancellation(
                &cx,
                &cancel,
                json!({"region": "eu-west"}),
                &reviewed,
                &review,
            )
            .await
            .expect("call_tool_with_reviewed_headers_and_cancellation must succeed")
        else {
            panic!("expected FinalCoreResult::ToolsCall");
        };
        assert_eq!(
            serde_json::to_value(result.payload).expect("serialize")["content"][0]["text"],
            "region:eu-west"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 2);

        // POSITIVE 3: multi-round call_tool_with_reviewed_headers succeeds.
        let FinalCoreResult::ToolsCall { result, .. } = client
            .call_tool_with_reviewed_headers(&cx, json!({"region": "ap-south"}), &reviewed, &review)
            .await
            .expect("call_tool_with_reviewed_headers must succeed")
        else {
            panic!("expected FinalCoreResult::ToolsCall");
        };
        assert_eq!(
            serde_json::to_value(result.payload).expect("serialize")["content"][0]["text"],
            "region:ap-south"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 3);
    });

    guard.cx.set_cancel_requested(true);
    guard
        .thread
        .take()
        .expect("header server handle")
        .join()
        .expect("header HTTP server settled cleanly");
}

/// Live end-to-end consumer-position proof for `modern::Server::with_scope_authorization`,
/// `modern::Server::with_operation_scope_authorization`, `ScopeImplicationPolicy`,
/// `ScopePolicyAuthProvider`, `ScopeRequestPolicy`, `OperationScopePolicy`,
/// `ScopedOperation`, `RequiredScopes`, `HttpSecurityPolicy::with_scope_authorization`,
/// and `HttpSecurityPolicy::with_sse_revalidation` with five RH-5 planted negatives.
#[test]
fn facade_server_scope_and_operation_authorization_end_to_end_closure() {
    use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
    use fastmcp_rust::http_admission::HttpEndpointConfig;
    use fastmcp_rust::modern::{
        HttpAdmissionLimits, HttpSecurityError, HttpSecurityPolicy, OperationScopePolicy,
        PROTOCOL_VERSION, RequiredScopes, ScopeImplicationPolicy, ScopePolicyAuthProvider,
        ScopePolicyError, ScopeRequestPolicy, ScopedOperation, ServerBuilder,
        SseRevalidationPolicy, ToolHandler,
    };
    use fastmcp_rust::{
        AuthContext, Content, HttpMethod, HttpRequest, HttpServerConfig, McpContext, McpResult,
        ServerHttpEndpointResponse, StaticTokenVerifier, TokenAuthProvider, Tool, json,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // PLANTED NEGATIVE 1 (RH-5): cyclic implication graph is refused fail-closed.
    assert_eq!(
        ScopeImplicationPolicy::new(
            1,
            vec![
                ("a".to_owned(), "b".to_owned()),
                ("b".to_owned(), "a".to_owned()),
            ],
        )
        .err(),
        Some(ScopePolicyError::CyclicImplication)
    );

    let implications = ScopeImplicationPolicy::new(
        1,
        vec![
            ("admin".to_owned(), "write".to_owned()),
            ("write".to_owned(), "read".to_owned()),
        ],
    )
    .expect("acyclic scope implications");

    let required = |scopes: &[&str]| {
        RequiredScopes::new(scopes.iter().map(|s| (*s).to_owned()).collect())
            .expect("valid required scopes")
    };
    let method_policy = ScopeRequestPolicy::new(
        1,
        implications.clone(),
        vec![
            ("tools/list".to_owned(), required(&["read"])),
            ("tools/call".to_owned(), required(&["read"])),
        ],
    )
    .expect("valid method policy");
    let operation_policy = OperationScopePolicy::new(
        1,
        method_policy,
        vec![
            (
                ScopedOperation::ToolCall("read_doc".to_owned()),
                required(&["read"]),
            ),
            (
                ScopedOperation::ToolCall("write_doc".to_owned()),
                required(&["write"]),
            ),
        ],
    )
    .expect("valid operation scope policy");
    let adapted_request_policy =
        ScopeRequestPolicy::for_operations(operation_policy.clone()).expect("adapted policy");

    let revalidation =
        SseRevalidationPolicy::new(Duration::from_millis(50), Duration::from_millis(25), 8)
            .expect("valid SSE revalidation policy");
    let base_security = HttpSecurityPolicy::new(
        HttpEndpointConfig::new(
            "/mcp",
            HttpAdmissionLimits::new(32, 8192, 65536).expect("valid admission limits"),
        )
        .expect("valid endpoint config"),
        "https://scope-closure.example",
        vec![],
    )
    .expect("valid HTTP security policy");
    let security = base_security
        .with_scope_authorization(adapted_request_policy.clone())
        .expect("install first scope policy")
        .with_sse_revalidation(revalidation)
        .expect("install SSE revalidation");

    // PLANTED NEGATIVE 2 (RH-5): installing a second scope policy on the same
    // HttpSecurityPolicy fails closed rather than replacing or widening policy.
    assert_eq!(
        security
            .clone()
            .with_scope_authorization(adapted_request_policy.clone())
            .err(),
        Some(HttpSecurityError::InvalidPolicy)
    );

    struct CountingTool {
        name: &'static str,
        invocations: Arc<AtomicUsize>,
    }

    impl ToolHandler for CountingTool {
        fn definition(&self) -> Tool {
            Tool {
                name: self.name.to_owned(),
                description: Some("counting scope-gated tool".to_owned()),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(
            &self,
            _ctx: &McpContext,
            _arguments: serde_json::Value,
        ) -> McpResult<Vec<Content>> {
            let count = self.invocations.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(vec![Content::Text {
                text: format!("{}:{count}", self.name),
            }])
        }
    }

    let read_invocations = Arc::new(AtomicUsize::new(0));
    let write_invocations = Arc::new(AtomicUsize::new(0));

    let make_auth_provider = || {
        let mut admin_facts = AuthContext::with_subject("alice-admin");
        admin_facts.scopes = vec!["admin".to_owned()];
        let mut reader_facts = AuthContext::with_subject("bob-reader");
        reader_facts.scopes = vec!["read".to_owned()];
        let verifier = StaticTokenVerifier::new([
            ("admin-token-secret", admin_facts),
            ("reader-token-secret", reader_facts),
        ])
        .expect("static token verifier");
        ScopePolicyAuthProvider::new(TokenAuthProvider::new(verifier), implications.clone())
    };

    let build_server = || {
        ServerBuilder::new("facade-scope-closure", "1.0.0")
            .http_config(HttpServerConfig::new().mcp_path("/mcp").max_connections(4))
            .auth_provider(make_auth_provider())
            .tool(CountingTool {
                name: "read_doc",
                invocations: Arc::clone(&read_invocations),
            })
            .tool(CountingTool {
                name: "write_doc",
                invocations: Arc::clone(&write_invocations),
            })
            .build()
    };

    let ordinary_endpoint = build_server()
        .with_operation_scope_authorization(operation_policy)
        .expect("install operation scope authorization on modern::Server")
        .into_http_endpoint()
        .expect("build ordinary HTTP endpoint");

    let secured_endpoint = build_server()
        .with_scope_authorization(adapted_request_policy)
        .expect("install adapted scope authorization on modern::Server")
        .into_http_endpoint()
        .expect("build secured HTTP endpoint");

    let make_tool_request = |id: i64, token: Option<&str>, tool_name: &str| {
        let mut req = HttpRequest::new(HttpMethod::Post, "/mcp")
            .with_header("host", "scope-closure.example")
            .with_header("content-type", "application/json")
            .with_header("accept", "application/json")
            .with_header("mcp-protocol-version", PROTOCOL_VERSION)
            .with_header("mcp-method", "tools/call")
            .with_header("mcp-name", tool_name)
            .with_body(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {},
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities": {},
                        }
                    }
                }))
                .expect("serialize tool call"),
            );
        if let Some(bearer) = token {
            req = req.with_header("authorization", format!("Bearer {bearer}"));
        }
        req
    };

    let rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("scope test reactor"))
        .blocking_threads(1, 4)
        .build()
        .expect("scope test runtime");

    rt.block_on(async move {
        let cx = fastmcp_rust::Cx::current().expect("scope test Cx");

        // POSITIVE 1 (ordinary dispatch via modern::Server::with_operation_scope_authorization):
        // "admin" implies "write" and "read", so write_doc succeeds.
        let mut admin_session = ordinary_endpoint
            .open_session(&cx)
            .expect("open ordinary admin session");
        let resp = Box::pin(admin_session.handle_async(
            &cx,
            make_tool_request(1, Some("admin-token-secret"), "write_doc"),
        ))
        .await
        .expect("ordinary admin write_doc");
        let ServerHttpEndpointResponse::Immediate(http_resp) = resp else {
            panic!("expected immediate JSON response");
        };
        assert_eq!(http_resp.status.0, 200);
        let doc: serde_json::Value =
            serde_json::from_slice(&http_resp.body).expect("parse ordinary response");
        assert_eq!(doc["result"]["content"][0]["text"], "write_doc:1");
        assert_eq!(write_invocations.load(Ordering::SeqCst), 1);
        admin_session.close(&cx).await;

        // Open a distinct session for bob-reader so denials below exercise
        // operation-scope enforcement rather than cross-principal session binding.
        let mut reader_session = ordinary_endpoint
            .open_session(&cx)
            .expect("open ordinary reader session");

        // PLANTED NEGATIVE 3 (RH-5, ordinary dispatch): reader-only token calling
        // write_doc is rejected before handler execution (write_invocations unchanged).
        let resp = Box::pin(reader_session.handle_async(
            &cx,
            make_tool_request(2, Some("reader-token-secret"), "write_doc"),
        ))
        .await
        .expect("ordinary reader write_doc response");
        let ServerHttpEndpointResponse::Immediate(http_resp) = resp else {
            panic!("expected immediate JSON error response");
        };
        let doc: serde_json::Value =
            serde_json::from_slice(&http_resp.body).expect("parse denied response");
        assert_eq!(doc["error"]["message"], "Operation is not permitted");
        assert_eq!(
            write_invocations.load(Ordering::SeqCst),
            1,
            "denied reader call must not invoke write_doc"
        );

        // PLANTED NEGATIVE 4 (RH-5, ordinary dispatch): reader-only token calling
        // an unconfigured/unknown tool returns the identical opaque error.
        let resp = Box::pin(reader_session.handle_async(
            &cx,
            make_tool_request(3, Some("reader-token-secret"), "unknown_tool"),
        ))
        .await
        .expect("ordinary unknown tool response");
        let ServerHttpEndpointResponse::Immediate(http_resp) = resp else {
            panic!("expected immediate JSON error response");
        };
        let doc: serde_json::Value =
            serde_json::from_slice(&http_resp.body).expect("parse unknown tool response");
        assert_eq!(doc["error"]["message"], "Operation is not permitted");
        reader_session.close(&cx).await;

        // POSITIVE 2 (secured HTTP via HttpSecurityPolicy::with_scope_authorization +
        // modern::Server::with_scope_authorization): reader token calls read_doc.
        let secured_ok = Box::pin(secured_endpoint.handle_secured_async(
            &cx,
            &security,
            make_tool_request(4, Some("reader-token-secret"), "read_doc"),
        ))
        .await
        .expect("secured read_doc");
        assert_eq!(secured_ok.response().status.0, 200);
        assert_eq!(read_invocations.load(Ordering::SeqCst), 1);

        // PLANTED NEGATIVE 5 (RH-5, secured HTTP): identical reader token calling
        // write_doc receives HTTP 403 empty body; anonymous receives HTTP 401;
        // handler invocation counters remain strictly unchanged.
        let secured_forbidden = Box::pin(secured_endpoint.handle_secured_async(
            &cx,
            &security,
            make_tool_request(5, Some("reader-token-secret"), "write_doc"),
        ))
        .await
        .expect("secured forbidden response");
        assert_eq!(secured_forbidden.response().status.0, 403);
        assert!(secured_forbidden.response().body.is_empty());
        assert_eq!(write_invocations.load(Ordering::SeqCst), 1);

        let secured_anon = Box::pin(secured_endpoint.handle_secured_async(
            &cx,
            &security,
            make_tool_request(6, None, "read_doc"),
        ))
        .await
        .expect("secured unauthorized response");
        assert_eq!(secured_anon.response().status.0, 401);
        assert_eq!(read_invocations.load(Ordering::SeqCst), 1);
    });
}

/// Live end-to-end consumer-position proof for `modern::HttpClient::instructions`,
/// `active_http_subscription_request_id`, and `cancel_http_subscription` with
/// an RH-5 planted negative verifying an unrelated request ID leaves the active
/// subscription untouched.
#[test]
fn facade_modern_http_client_instructions_and_subscription_cancel_closure() {
    use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
    use fastmcp_rust::modern::{
        ClientBuilder, RequestId, ServerBuilder, SseLimits, SubscriptionFilter,
    };
    use fastmcp_rust::{HttpServerConfig, OperatorLifecycle, OperatorSnapshotSource};

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let server_thread = std::thread::spawn(move || {
        let rt = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().expect("sub-cancel server reactor"))
            .blocking_threads(0, 4)
            .build()
            .expect("sub-cancel server runtime");
        rt.block_on(async move {
            let cx = fastmcp_rust::Cx::current().expect("sub-cancel server Cx");
            let bound = ServerBuilder::new("facade-sub-cancel", "1.0.0")
                .instructions("Use facade scope rules")
                .http_config(HttpServerConfig::new().max_connections(4))
                .build()
                .bind_http(&cx, "127.0.0.1:0")
                .await
                .expect("bind loopback HTTP server");
            let addr = bound.local_addr().expect("HTTP local addr");
            let operator = bound.operator_handle();
            let serve_cx = cx.clone();
            let mut serve_task = cx
                .spawn(move |_| async move { bound.serve(&serve_cx).await })
                .expect("spawn HTTP serve");
            let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !operator
                .operator_snapshot()
                .is_ok_and(|snap| snap.lifecycle() == OperatorLifecycle::Running)
            {
                assert!(std::time::Instant::now() < ready_deadline);
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            let _ = ready_tx.send((addr, cx.clone()));
            while cx.checkpoint().is_ok() {
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
            let _ = operator.begin_drain();
            let _ = serve_task.join(&cx).await;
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

    let (addr, server_cx) = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("sub-cancel HTTP server ready");
    let mut guard = ServerGuard {
        cx: server_cx,
        thread: Some(server_thread),
    };
    let endpoint = CanonicalHttpUrl::parse(&format!("http://{addr}/mcp")).expect("loopback URL");

    let rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("sub-cancel client reactor"))
        .blocking_threads(0, 2)
        .build()
        .expect("sub-cancel client runtime");

    rt.block_on(async move {
        let cx = fastmcp_rust::Cx::current().expect("sub-cancel client Cx");
        let mut client = ClientBuilder::new()
            .connect_http_with_cx(&cx, endpoint)
            .await
            .expect("connect modern::HttpClient");

        // POSITIVE 1: instructions retained from final discovery are accessible.
        assert_eq!(client.instructions(), Some("Use facade scope rules"));
        assert_eq!(client.active_http_subscription_request_id(), None);

        // POSITIVE 2: starting an incremental catalog listener publishes its request ID.
        client
            .start_subscriptions_listener(
                &cx,
                SubscriptionFilter {
                    tools_list_changed: Some(true),
                    ..SubscriptionFilter::default()
                },
                SseLimits::new(4_096, 65_536, 16).expect("bounded SSE limits"),
            )
            .await
            .expect("start incremental HTTP catalog listener");
        let active_id = client
            .active_http_subscription_request_id()
            .cloned()
            .expect("active subscription request ID must be retained");

        // PLANTED NEGATIVE (RH-5): cancelling with a non-matching request ID
        // returns false and leaves the active listener untouched.
        let wrong_id = RequestId::String("not-the-active-listener".to_owned());
        assert!(
            !client.cancel_http_subscription(&wrong_id),
            "non-matching request ID must not retire the active HTTP listener"
        );
        assert_eq!(
            client.active_http_subscription_request_id(),
            Some(&active_id),
            "failed cancel must leave active listener state unchanged"
        );

        // POSITIVE 3: cancelling with the active request ID retires the listener
        // once, clears the active ID, and leaves ordinary RPCs usable.
        assert!(client.cancel_http_subscription(&active_id));
        assert_eq!(client.active_http_subscription_request_id(), None);
        assert!(!client.cancel_http_subscription(&active_id));

        let tools = client
            .list_tools(&cx, None)
            .await
            .expect("ordinary RPC must succeed after retiring incremental listener");
        assert!(tools.tools.is_empty());
    });

    guard.cx.set_cancel_requested(true);
    guard
        .thread
        .take()
        .expect("sub-cancel server handle")
        .join()
        .expect("sub-cancel HTTP server settled cleanly");
}

/// Live end-to-end consumer-position proof using ONLY `fastmcp_rust::modern::*`
/// for modern reverse handlers (`elicitation/create` + `roots/list`),
/// `ClientCapabilities` (`ElicitationCapability`, `RootsCapability`,
/// `SamplingCapability`), `admit_final_form_schema`, `SchemaResourceRegistry`,
/// and `RejectingExtensionNegotiationResolver` — with positive + RH-5 planted
/// negatives (invalid nested form schema rejected, decline propagated without
/// leaking accepted fields, missing elicitation capability refused with 0
/// client handler invocations, and registry limit overflow rejected).
#[test]
fn facade_modern_reverse_handlers_elicitation_and_form_schema_end_to_end_closure() {
    use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
    use fastmcp_rust::modern::{
        AdmittedFinalFormSchema, BoxFuture, ClientBuilder, ClientCapabilities, CompleteResult,
        ContentBlock, Cx, ElicitAction, ElicitContentValue, ElicitRequestParams, ElicitResult,
        ElicitationCapability, ExtensionSettings, ExtensionSettingsCompatibilityResolver,
        FinalCallToolResult, FinalElicitationContextExt, FinalEmbeddedRootsListParams,
        FinalEmbeddedRootsListResult, FinalRootsContextExt, FinalToolOutcome, McpContext,
        McpOutcome, McpResult, MrtrCompletedInputs, Outcome, RejectingExtensionNegotiationResolver,
        ResultMeta, ReverseRequestCancellation, ReverseRequestFuture, ReverseRequestHandlers, Root,
        RootsCapability, SamplingCapability, SchemaAdmissionError, SchemaRegistryError,
        SchemaRegistryLimits, SchemaResourceRegistry, ServerBuilder, ToolHandler,
        admit_final_form_schema,
    };
    use fastmcp_rust::{
        Content, HttpServerConfig, OperatorLifecycle, OperatorSnapshotSource, Tool, json,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // POSITIVE 0 + RH-5 PLANTED NEGATIVE 0: `admit_final_form_schema` admits a
    // flat primitive object schema and rejects nested object schemas fail-closed.
    let valid_form: AdmittedFinalFormSchema = admit_final_form_schema(json!({
        "type": "object",
        "properties": {
            "environment": { "type": "string" }
        },
        "required": ["environment"]
    }))
    .expect("flat primitive object form schema must be admitted");
    let nested_err: SchemaAdmissionError = admit_final_form_schema(json!({
        "type": "object",
        "properties": {
            "nested": {
                "type": "object",
                "properties": { "bad": { "type": "string" } }
            }
        }
    }))
    .expect_err("nested object property must be rejected by admit_final_form_schema");
    assert!(!nested_err.to_string().is_empty());

    // POSITIVE 1 + RH-5 PLANTED NEGATIVE 1: `SchemaResourceRegistry` admits a
    // valid schema resource and enforces `SchemaRegistryLimits` fail-closed.
    let limits = SchemaRegistryLimits::new(1, 1_024, 4_096).expect("valid schema registry limits");
    let mut registry = SchemaResourceRegistry::new(limits);
    registry
        .insert(
            "https://example.test/schemas/deploy/v1",
            valid_form.schema().clone(),
        )
        .expect("first schema within limits must be admitted");
    assert_eq!(registry.len(), 1);
    let _compiled = registry
        .compile("https://example.test/schemas/deploy/v1")
        .expect("admitted schema compiles cleanly");
    let overflow_err: SchemaRegistryError = registry
        .insert(
            "https://example.test/schemas/deploy/v2",
            json!({"type": "object"}),
        )
        .expect_err("exceeding max_schemas=1 must fail closed");
    assert_eq!(overflow_err, SchemaRegistryError::ResourceLimit);
    assert_eq!(
        registry.len(),
        1,
        "rejected insert must not mutate registry"
    );

    // RH-5 PLANTED NEGATIVE 2: `RejectingExtensionNegotiationResolver` refuses
    // extension compatibility negotiation fail-closed.
    let descriptor = fastmcp_rust::modern::ExtensionDescriptor {
        id: fastmcp_rust::modern::ExtensionId::parse("com.example/unknown-ext")
            .expect("valid extension id"),
        client_settings: fastmcp_rust::modern::ExtensionSettingsSchema {
            schema_id: "https://example.test/ext/client".to_owned(),
            codec_id: "example-client".to_owned(),
        },
        server_settings: fastmcp_rust::modern::ExtensionSettingsSchema {
            schema_id: "https://example.test/ext/server".to_owned(),
            codec_id: "example-server".to_owned(),
        },
        resolver: fastmcp_rust::modern::ExtensionNegotiationResolver {
            id: "https://example.test/ext/resolver".to_owned(),
            version: 1,
            fallback: fastmcp_rust::modern::ExtensionFallbackPolicy::RejectOneSided,
        },
        method: None,
        notification: None,
        result_discriminator: None,
        routing_headers: Vec::new(),
        stdio_correlation: None,
    };
    let empty_settings = ExtensionSettings::new(json!({})).expect("empty extension settings");
    let mut rejector = RejectingExtensionNegotiationResolver;
    assert!(
        rejector
            .resolve(&descriptor, &empty_settings, &empty_settings)
            .is_err(),
        "RejectingExtensionNegotiationResolver must fail closed"
    );

    fn text_outcome(text: impl Into<String>) -> FinalToolOutcome {
        FinalToolOutcome::Complete(CompleteResult::new(
            FinalCallToolResult {
                content: vec![ContentBlock::Text {
                    text: text.into(),
                    annotations: None,
                    meta: None,
                    additional: BTreeMap::new(),
                }],
                is_error: false,
                structured_content: None,
            },
            ResultMeta::empty(),
        ))
    }

    struct ConfirmDeployTool {
        schema: serde_json::Value,
    }
    impl ToolHandler for ConfirmDeployTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "confirm_deploy".to_owned(),
                description: Some("MRTR elicitation tool".to_owned()),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(
            &self,
            _ctx: &McpContext,
            _arguments: serde_json::Value,
        ) -> McpResult<Vec<Content>> {
            Ok(vec![])
        }

        fn call_final_outcome_async_resuming_in_request<'a>(
            &'a self,
            ctx: &'a McpContext,
            _request_cx: &'a Cx,
            _arguments: serde_json::Value,
            resume_inputs: Option<&'a MrtrCompletedInputs>,
        ) -> BoxFuture<'a, McpOutcome<FinalToolOutcome>> {
            let schema = self.schema.clone();
            Box::pin(async move {
                if let Some(inputs) = resume_inputs {
                    match inputs.elicitation("confirm") {
                        Ok(Some(elicit)) => match elicit.action {
                            ElicitAction::Accept => {
                                let env = match elicit
                                    .content
                                    .as_ref()
                                    .and_then(|map| map.get("environment"))
                                {
                                    Some(ElicitContentValue::String(s)) => s.clone(),
                                    _ => "missing".to_owned(),
                                };
                                Outcome::Ok(text_outcome(format!("accepted:{env}")))
                            }
                            ElicitAction::Decline => Outcome::Ok(text_outcome("declined")),
                            ElicitAction::Cancel => Outcome::Ok(text_outcome("cancelled")),
                        },
                        Ok(None) => Outcome::Err(fastmcp_rust::McpError::internal_error(
                            "missing resumed elicitation input",
                        )),
                        Err(err) => Outcome::Err(err),
                    }
                } else {
                    match ctx
                        .final_elicitation_form("confirm", "Select deploy environment", schema)
                        .and_then(|req| req.into_input_required())
                    {
                        Ok(input_required) => {
                            Outcome::Ok(FinalToolOutcome::InputRequired(input_required))
                        }
                        Err(err) => Outcome::Err(err),
                    }
                }
            })
        }
    }

    struct InspectRootsTool;
    impl ToolHandler for InspectRootsTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "inspect_roots".to_owned(),
                description: Some("MRTR roots tool".to_owned()),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(
            &self,
            _ctx: &McpContext,
            _arguments: serde_json::Value,
        ) -> McpResult<Vec<Content>> {
            Ok(vec![])
        }

        fn call_final_outcome_async_resuming_in_request<'a>(
            &'a self,
            ctx: &'a McpContext,
            _request_cx: &'a Cx,
            _arguments: serde_json::Value,
            resume_inputs: Option<&'a MrtrCompletedInputs>,
        ) -> BoxFuture<'a, McpOutcome<FinalToolOutcome>> {
            Box::pin(async move {
                if let Some(inputs) = resume_inputs {
                    match inputs.roots("roots") {
                        Ok(Some(res)) => {
                            let uris = res
                                .roots
                                .iter()
                                .map(|root| {
                                    format!("{}:{}", root.name.as_deref().unwrap_or(""), root.uri)
                                })
                                .collect::<Vec<_>>()
                                .join(",");
                            Outcome::Ok(text_outcome(uris))
                        }
                        Ok(None) => Outcome::Err(fastmcp_rust::McpError::internal_error(
                            "missing resumed roots input",
                        )),
                        Err(err) => Outcome::Err(err),
                    }
                } else {
                    match ctx
                        .final_roots("roots", FinalEmbeddedRootsListParams::default())
                        .and_then(|req| req.into_input_required())
                    {
                        Ok(input_required) => {
                            Outcome::Ok(FinalToolOutcome::InputRequired(input_required))
                        }
                        Err(err) => Outcome::Err(err),
                    }
                }
            })
        }
    }

    let form_schema = valid_form.schema().clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let server_thread = std::thread::spawn(move || {
        let rt = RuntimeBuilder::current_thread()
            .with_reactor(create_reactor().expect("mrtr server reactor"))
            .blocking_threads(0, 4)
            .build()
            .expect("mrtr server runtime");
        rt.block_on(async move {
            let cx = Cx::current().expect("mrtr server Cx");
            let bound = ServerBuilder::new("facade-mrtr-reverse", "1.0.0")
                .http_config(HttpServerConfig::new().max_connections(8))
                .tool(ConfirmDeployTool {
                    schema: form_schema,
                })
                .tool(InspectRootsTool)
                .build()
                .bind_http(&cx, "127.0.0.1:0")
                .await
                .expect("bind modern HTTP MRTR server");
            let addr = bound.local_addr().expect("MRTR HTTP local addr");
            let operator = bound.operator_handle();
            let serve_cx = cx.clone();
            let mut serve_task = cx
                .spawn(move |_| async move { bound.serve(&serve_cx).await })
                .expect("spawn MRTR HTTP serve");
            let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !operator
                .operator_snapshot()
                .is_ok_and(|snap| snap.lifecycle() == OperatorLifecycle::Running)
            {
                assert!(std::time::Instant::now() < ready_deadline);
                asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            let _ = ready_tx.send((addr, cx.clone()));
            while cx.checkpoint().is_ok() {
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
            let _ = operator.begin_drain();
            let _ = serve_task.join(&cx).await;
        });
    });

    struct ServerGuard {
        cx: Cx,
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

    let (addr, server_cx) = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("MRTR HTTP server ready");
    let mut guard = ServerGuard {
        cx: server_cx,
        thread: Some(server_thread),
    };
    let endpoint = CanonicalHttpUrl::parse(&format!("http://{addr}/mcp")).expect("loopback URL");

    let rt = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("mrtr client reactor"))
        .blocking_threads(0, 2)
        .build()
        .expect("mrtr client runtime");

    rt.block_on(async move {
        let cx = Cx::current().expect("mrtr client Cx");

        // POSITIVE 2 (live HTTP MRTR elicitation + roots via modern_reverse_request_handlers):
        let elicit_calls = Arc::new(AtomicUsize::new(0));
        let roots_calls = Arc::new(AtomicUsize::new(0));
        let elicit_calls_h = Arc::clone(&elicit_calls);
        let roots_calls_h = Arc::clone(&roots_calls);

        let handlers = ReverseRequestHandlers::new()
            .with_modern_elicitation_create(
                move |_cx,
                      _cancel: ReverseRequestCancellation,
                      params: ElicitRequestParams|
                      -> ReverseRequestFuture<'_, ElicitResult> {
                    let calls = Arc::clone(&elicit_calls_h);
                    Box::pin(async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        assert!(matches!(params, ElicitRequestParams::Form(_)));
                        let mut content = HashMap::new();
                        content.insert(
                            "environment".to_owned(),
                            ElicitContentValue::String("staging".to_owned()),
                        );
                        Ok(ElicitResult::accept(content))
                    })
                },
            )
            .with_modern_roots_list(
                move |_cx,
                      _cancel: ReverseRequestCancellation,
                      _params: FinalEmbeddedRootsListParams|
                      -> ReverseRequestFuture<'_, FinalEmbeddedRootsListResult> {
                    let calls = Arc::clone(&roots_calls_h);
                    Box::pin(async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(FinalEmbeddedRootsListResult {
                            roots: vec![Root::with_name("file:///srv/app", "app")],
                        })
                    })
                },
            );

        let mut accept_client = ClientBuilder::new()
            .capabilities(ClientCapabilities {
                elicitation: Some(ElicitationCapability::form()),
                roots: Some(RootsCapability {
                    list_changed: false,
                }),
                sampling: Some(SamplingCapability::default()),
                ..ClientCapabilities::default()
            })
            .modern_reverse_request_handlers(handlers)
            .connect_http_with_cx(&cx, endpoint.clone())
            .await
            .expect("connect modern::HttpClient with modern reverse handlers");

        let deploy_res = accept_client
            .call_tool(&cx, "confirm_deploy", json!({}))
            .await
            .expect("live MRTR elicitation accept round-trip must succeed");
        assert_eq!(elicit_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            serde_json::to_value(deploy_res).expect("serialize deploy")["content"][0]["text"],
            "accepted:staging"
        );

        let roots_res = accept_client
            .call_tool(&cx, "inspect_roots", json!({}))
            .await
            .expect("live MRTR roots round-trip must succeed");
        assert_eq!(roots_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            serde_json::to_value(roots_res).expect("serialize roots")["content"][0]["text"],
            "app:file:///srv/app"
        );

        // RH-5 PLANTED NEGATIVE 3 (decline path): identical request with
        // `ElicitResult::decline()` propagates decline without accepted data.
        let decline_calls = Arc::new(AtomicUsize::new(0));
        let decline_calls_h = Arc::clone(&decline_calls);
        let mut decline_client = ClientBuilder::new()
            .capabilities(ClientCapabilities {
                elicitation: Some(ElicitationCapability::form()),
                ..ClientCapabilities::default()
            })
            .modern_reverse_request_handlers(
                ReverseRequestHandlers::new().with_modern_elicitation_create(
                    move |_cx, _cancel, _params| {
                        let calls = Arc::clone(&decline_calls_h);
                        Box::pin(async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(ElicitResult::decline())
                        })
                    },
                ),
            )
            .connect_http_with_cx(&cx, endpoint.clone())
            .await
            .expect("connect declining modern::HttpClient");
        let declined = decline_client
            .call_tool(&cx, "confirm_deploy", json!({}))
            .await
            .expect("declined elicitation must settle cleanly");
        assert_eq!(decline_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            serde_json::to_value(declined).expect("serialize declined")["content"][0]["text"],
            "declined"
        );

        // RH-5 PLANTED NEGATIVE 4 (explicit URL-only elicitation restriction):
        // restricting `ClientCapabilities.elicitation` to `ElicitationCapability::url()`
        // is preserved even with an installed modern elicitation handler, so calling
        // the form-elicitation tool fails closed with 0 client handler invocations.
        let unadvertised_calls = Arc::new(AtomicUsize::new(0));
        let unadvertised_calls_h = Arc::clone(&unadvertised_calls);
        let mut url_only_client = ClientBuilder::new()
            .capabilities(ClientCapabilities {
                elicitation: Some(ElicitationCapability::url()),
                ..ClientCapabilities::default()
            })
            .modern_reverse_request_handlers(
                ReverseRequestHandlers::new().with_modern_elicitation_create(
                    move |_cx, _cancel, _params| {
                        let calls = Arc::clone(&unadvertised_calls_h);
                        Box::pin(async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(ElicitResult::accept_url())
                        })
                    },
                ),
            )
            .connect_http_with_cx(&cx, endpoint)
            .await
            .expect("connect modern::HttpClient with URL-only elicitation capability");
        let cap_res = url_only_client
            .call_tool(&cx, "confirm_deploy", json!({}))
            .await
            .expect("form-mode refusal returns a tool-level MCP error result");
        assert!(
            cap_res.is_error,
            "calling form-mode confirm_deploy with URL-only capability must return is_error=true"
        );
        let err_text = serde_json::to_value(&cap_res).expect("serialize tool error")["content"][0]
            ["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            err_text.contains("Final elicitation mode is not advertised by the client"),
            "expected explicit form-mode capability rejection, got: {err_text}"
        );
        assert_eq!(
            unadvertised_calls.load(Ordering::SeqCst),
            0,
            "unadvertised form elicitation handler must never be invoked"
        );
    });

    guard.cx.set_cancel_requested(true);
    guard
        .thread
        .take()
        .expect("mrtr server handle")
        .join()
        .expect("MRTR HTTP server settled cleanly");
}

/// Live consumer-position proof for `ServerBuilder::{log_level, log_level_filter}`
/// and `Server::{logging_config, console_config}` across `modern` (plus `auto`
/// and `legacy_2024` when `legacy-2024-11-05` is enabled), together with a live
/// `modern::ServerBuilder::mount` proof verifying tool prefixing, exact
/// resource-URI preservation, and RH-5 planted negatives (overriding a verbose
/// log level down to `Off` does not leak the prior filter, and calling the
/// unprefixed mounted tool name is rejected fail-closed).
#[test]
fn facade_server_log_level_config_inspection_and_mount_uri_preservation_closure() {
    use asupersync::runtime::RuntimeBuilder;
    use fastmcp_rust::memory::create_memory_transport_pair;
    use fastmcp_rust::modern::{
        ClientInfo, FinalCoreResult, FinalResource, McpContext, McpRequestCancellation, McpResult,
        MemoryClient, ResourceHandler, ServerBuilder, ToolHandler, logging,
    };
    use fastmcp_rust::{Content, CoreResult, ListResourcesParams, ResourceContent, Tool, json};

    // POSITIVE 1 (modern): `log_level` propagates to both `logging_config()` and `console_config()`.
    let debug_server = ServerBuilder::new("modern-log-debug", "1.0.0")
        .log_level(logging::Level::Debug)
        .build();
    assert_eq!(
        debug_server.logging_config().level,
        logging::LevelFilter::Debug
    );
    assert_eq!(
        debug_server.console_config().log_level,
        logging::LevelFilter::Debug
    );

    // RH-5 PLANTED NEGATIVE 1 (modern): overriding verbose `Trace` down to
    // `LevelFilter::Off` clears verbosity on BOTH `logging_config()` and `console_config()`.
    let silent_server = ServerBuilder::new("modern-log-off", "1.0.0")
        .log_level(logging::Level::Trace)
        .log_level_filter(logging::LevelFilter::Off)
        .build();
    assert_eq!(
        silent_server.logging_config().level,
        logging::LevelFilter::Off
    );
    assert_eq!(
        silent_server.console_config().log_level,
        logging::LevelFilter::Off
    );

    #[cfg(feature = "legacy-2024-11-05")]
    {
        let auto_debug = fastmcp_rust::auto::ServerBuilder::new("auto-log-debug", "1.0.0")
            .log_level(fastmcp_rust::auto::logging::Level::Warn)
            .build();
        assert_eq!(
            auto_debug.logging_config().level,
            fastmcp_rust::auto::logging::LevelFilter::Warn
        );
        assert_eq!(
            auto_debug.console_config().log_level,
            fastmcp_rust::auto::logging::LevelFilter::Warn
        );
        let auto_off = fastmcp_rust::auto::ServerBuilder::new("auto-log-off", "1.0.0")
            .log_level(fastmcp_rust::auto::logging::Level::Debug)
            .log_level_filter(fastmcp_rust::auto::logging::LevelFilter::Off)
            .build();
        assert_eq!(
            auto_off.logging_config().level,
            fastmcp_rust::auto::logging::LevelFilter::Off
        );
        assert_eq!(
            auto_off.console_config().log_level,
            fastmcp_rust::auto::logging::LevelFilter::Off
        );

        let legacy_err = fastmcp_rust::legacy_2024::ServerBuilder::new("legacy-log-error", "1.0.0")
            .log_level(fastmcp_rust::legacy_2024::logging::Level::Error)
            .build();
        assert_eq!(
            legacy_err.logging_config().level,
            fastmcp_rust::legacy_2024::logging::LevelFilter::Error
        );
        assert_eq!(
            legacy_err.console_config().log_level,
            fastmcp_rust::legacy_2024::logging::LevelFilter::Error
        );
        let legacy_off = fastmcp_rust::legacy_2024::ServerBuilder::new("legacy-log-off", "1.0.0")
            .log_level(fastmcp_rust::legacy_2024::logging::Level::Debug)
            .log_level_filter(fastmcp_rust::legacy_2024::logging::LevelFilter::Off)
            .build();
        assert_eq!(
            legacy_off.logging_config().level,
            fastmcp_rust::legacy_2024::logging::LevelFilter::Off
        );
        assert_eq!(
            legacy_off.console_config().log_level,
            fastmcp_rust::legacy_2024::logging::LevelFilter::Off
        );
    }

    // POSITIVE 2 + RH-5 PLANTED NEGATIVE 2: live `modern::ServerBuilder::mount`
    // prefixes child tool names (`sub/ping`) while preserving exact resource URIs
    // (`mcp://docs/readme`), and rejects unprefixed `ping`.
    struct ChildPingTool;
    impl ToolHandler for ChildPingTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "ping".to_owned(),
                description: Some("child ping".to_owned()),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(
            &self,
            _ctx: &McpContext,
            _arguments: serde_json::Value,
        ) -> McpResult<Vec<Content>> {
            Ok(vec![Content::Text {
                text: "child-pong".to_owned(),
            }])
        }
    }

    struct ExactUriResource;
    impl ResourceHandler for ExactUriResource {
        fn definition(&self) -> fastmcp_rust::Resource {
            fastmcp_rust::Resource {
                uri: "mcp://docs/readme".to_owned(),
                name: "readme".to_owned(),
                description: Some("exact URI doc".to_owned()),
                mime_type: Some("text/plain".to_owned()),
                icon: None,
                version: None,
                tags: vec![],
            }
        }

        fn read(&self, _ctx: &McpContext) -> McpResult<Vec<ResourceContent>> {
            Ok(vec![ResourceContent {
                uri: "mcp://docs/readme".to_owned(),
                mime_type: Some("text/plain".to_owned()),
                text: Some("exact-uri-content".to_owned()),
                blob: None,
            }])
        }
    }

    let child = ServerBuilder::new("child", "1.0.0")
        .tool(ChildPingTool)
        .resource(ExactUriResource)
        .build();
    let parent = ServerBuilder::new("parent", "1.0.0")
        .log_level_filter(logging::LevelFilter::Warn)
        .mount(child, Some("sub"))
        .build();
    assert_eq!(parent.logging_config().level, logging::LevelFilter::Warn);

    let rt = RuntimeBuilder::current_thread()
        .build()
        .expect("mount closure runtime");
    rt.block_on(async move {
        let cx = fastmcp_rust::Cx::current().expect("mount closure Cx");
        let (client_transport, server_transport) = create_memory_transport_pair();
        let server_cx = cx.clone();
        let mut server_task = cx
            .spawn(move |_| async move { parent.serve_memory(&server_cx, server_transport).await })
            .expect("spawn mounted modern server");

        let mut client = MemoryClient::builder(ClientInfo {
            name: "mount-client".to_owned(),
            version: "1.0.0".to_owned(),
        })
        .connect(&cx, client_transport)
        .await
        .expect("connect modern MemoryClient");
        let cancel = McpRequestCancellation::new();

        // Prefixed tool succeeds.
        let CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) = client
            .call_tool(&cx, &cancel, "sub/ping", json!({}))
            .await
            .expect("mounted prefixed tool sub/ping must succeed")
        else {
            panic!("expected FinalCoreResult::ToolsCall");
        };
        assert_eq!(
            serde_json::to_value(result.payload).expect("serialize tool result")["content"][0]
                ["text"],
            "child-pong"
        );

        // Exact resource URI is preserved (not rewritten to `sub/mcp://...`).
        let CoreResult::Final(FinalCoreResult::ResourcesList { result, .. }) = client
            .list_resources(&cx, &cancel, ListResourcesParams::default())
            .await
            .expect("list_resources must succeed")
        else {
            panic!("expected FinalCoreResult::ResourcesList");
        };
        let uris: Vec<&str> = result
            .payload
            .resources
            .iter()
            .map(|r: &FinalResource| r.uri.as_str())
            .collect();
        assert_eq!(uris, vec!["mcp://docs/readme"]);

        let CoreResult::Final(FinalCoreResult::ResourcesRead { result, .. }) = client
            .read_resource(&cx, &cancel, "mcp://docs/readme")
            .await
            .expect("exact resource URI read must succeed")
        else {
            panic!("expected FinalCoreResult::ResourcesRead");
        };
        assert_eq!(
            serde_json::to_value(result.payload).expect("serialize read")["contents"][0]["text"],
            "exact-uri-content"
        );

        // RH-5 PLANTED NEGATIVE: calling the unprefixed child tool `ping` is rejected.
        let err = client
            .call_tool(&cx, &cancel, "ping", json!({}))
            .await
            .expect_err("unprefixed child tool name must be rejected on mounted server");
        assert!(
            !err.to_string().is_empty(),
            "rejected unprefixed tool call must return a non-empty error"
        );

        client.close(&cx).expect("close mount client");
        server_task
            .join(&cx)
            .await
            .expect("join mount server")
            .expect("mount server settled cleanly");
    });
}

/// Live consumer-position proof for `Server::{has_tools, has_resources,
/// has_prompts, display_stats, extension_handler_registry,
/// extension_registry_receipt}` (plus `info` and `capabilities` on `auto` and
/// `legacy_2024`), exercising both positive registrations and RH-5 empty/uninstalled
/// negatives using module-local imports across `modern`, `auto`, and `legacy_2024`.
#[test]
fn facade_server_capability_inspection_extension_receipt_and_display_stats_closure() {
    use std::collections::{BTreeMap, HashMap};

    use fastmcp_rust::modern::{
        ExtensionDescriptor, ExtensionDescriptorRegistry, ExtensionDirection,
        ExtensionFallbackPolicy, ExtensionHandlerRegistry, ExtensionHttpEraDisposition,
        ExtensionId, ExtensionMethodDescriptor, ExtensionNegotiationResolver,
        ExtensionSettingsSchema, McpContext, McpResult, PromptHandler,
        RejectingExtensionNegotiationResolver, ResourceHandler, ServerBuilder,
        ServerExtensionDiscovery, ToolHandler,
    };
    use fastmcp_rust::{
        Content, Prompt, PromptMessage, Resource, ResourceContent, Role, Tool, json,
    };

    let build_inspect_descriptors = || {
        let id = ExtensionId::parse("com.example/inspect").expect("inspect extension ID is valid");
        let mut registry = ExtensionDescriptorRegistry::new();
        registry
            .register(ExtensionDescriptor {
                id,
                client_settings: ExtensionSettingsSchema {
                    schema_id: "inspect-client-settings-v1".to_owned(),
                    codec_id: "inspect-client-codec-v1".to_owned(),
                },
                server_settings: ExtensionSettingsSchema {
                    schema_id: "inspect-server-settings-v1".to_owned(),
                    codec_id: "inspect-server-codec-v1".to_owned(),
                },
                resolver: ExtensionNegotiationResolver {
                    id: "inspect-settings-v1".to_owned(),
                    version: 1,
                    fallback: ExtensionFallbackPolicy::RejectOneSided,
                },
                method: Some(ExtensionMethodDescriptor {
                    name: "example/inspectEcho".to_owned(),
                    direction: ExtensionDirection::ClientToServer,
                    http_era_disposition: Some(ExtensionHttpEraDisposition::ModernExclusive),
                    legacy_fallback: false,
                }),
                notification: None,
                result_discriminator: None,
                routing_headers: Vec::new(),
                stdio_correlation: None,
            })
            .expect("inspect extension descriptor registers cleanly");
        registry
    };

    struct InspectTool;
    impl ToolHandler for InspectTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "inspect_ping".to_owned(),
                description: Some("inspection tool".to_owned()),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                icon: None,
                version: None,
                tags: vec![],
                annotations: None,
            }
        }

        fn call(
            &self,
            _ctx: &McpContext,
            _arguments: serde_json::Value,
        ) -> McpResult<Vec<Content>> {
            Ok(vec![Content::Text {
                text: "ok".to_owned(),
            }])
        }
    }

    struct InspectResource;
    impl ResourceHandler for InspectResource {
        fn definition(&self) -> Resource {
            Resource {
                uri: "mcp://inspect/doc".to_owned(),
                name: "doc".to_owned(),
                description: None,
                mime_type: Some("text/plain".to_owned()),
                icon: None,
                version: None,
                tags: vec![],
            }
        }

        fn read(&self, _ctx: &McpContext) -> McpResult<Vec<ResourceContent>> {
            Ok(vec![ResourceContent {
                uri: "mcp://inspect/doc".to_owned(),
                mime_type: Some("text/plain".to_owned()),
                text: Some("doc".to_owned()),
                blob: None,
            }])
        }
    }

    struct InspectPrompt;
    impl PromptHandler for InspectPrompt {
        fn definition(&self) -> Prompt {
            Prompt {
                name: "inspect_prompt".to_owned(),
                description: Some("inspection prompt".to_owned()),
                arguments: vec![],
                icon: None,
                version: None,
                tags: vec![],
            }
        }

        fn get(
            &self,
            _ctx: &McpContext,
            _arguments: HashMap<String, String>,
        ) -> McpResult<Vec<PromptMessage>> {
            Ok(vec![PromptMessage {
                role: Role::User,
                content: Content::Text {
                    text: "hello".to_owned(),
                },
            }])
        }
    }

    // RH-5 NEGATIVE (modern): empty server reports all capability flags false
    // and only the profile's default extension state (0 / None without `tasks`,
    // or 1 default official Tasks descriptor with `tasks`); `display_stats` is
    // a clean no-op when stats collection is disabled.
    let empty_modern = ServerBuilder::new("modern-empty", "0.1.0")
        .without_stats()
        .build();
    assert!(!empty_modern.has_tools());
    assert!(!empty_modern.has_resources());
    assert!(!empty_modern.has_prompts());
    #[cfg(feature = "tasks")]
    let empty_modern_receipt = {
        assert!(empty_modern.extension_handler_registry().is_some());
        let receipt = empty_modern
            .extension_registry_receipt()
            .expect("default Tasks runtime freezes its extension receipt");
        assert_eq!(receipt.descriptor_count(), 1);
        receipt.clone()
    };
    #[cfg(not(feature = "tasks"))]
    {
        assert!(empty_modern.extension_handler_registry().is_none());
        assert!(empty_modern.extension_registry_receipt().is_none());
    }
    assert!(empty_modern.stats().is_none());
    empty_modern.display_stats();

    // POSITIVE (modern): registered tool/resource/prompt and custom extension
    // descriptor surface true flags plus frozen handler registry & receipt with
    // strictly incremented descriptor count and distinct digest.
    let handlers = ExtensionHandlerRegistry::new(build_inspect_descriptors());
    let full_modern = ServerBuilder::new("modern-full", "1.2.3")
        .tool(InspectTool)
        .resource(InspectResource)
        .prompt(InspectPrompt)
        .extension_registry(
            handlers,
            ServerExtensionDiscovery {
                extensions: BTreeMap::new(),
            },
            RejectingExtensionNegotiationResolver,
        )
        .expect("modern extension_registry installs cleanly")
        .build();
    assert!(full_modern.has_tools());
    assert!(full_modern.has_resources());
    assert!(full_modern.has_prompts());
    assert!(full_modern.extension_handler_registry().is_some());
    let modern_receipt = full_modern
        .extension_registry_receipt()
        .expect("installed extension registry must expose a frozen receipt");
    #[cfg(feature = "tasks")]
    {
        assert_eq!(modern_receipt.descriptor_count(), 2);
        assert_ne!(
            modern_receipt.digest(),
            empty_modern_receipt.digest(),
            "adding a custom extension descriptor must change the frozen receipt digest"
        );
    }
    #[cfg(not(feature = "tasks"))]
    assert_eq!(modern_receipt.descriptor_count(), 1);
    assert_ne!(modern_receipt.digest(), &[0_u8; 32]);
    assert!(full_modern.stats().is_some());

    #[cfg(feature = "legacy-2024-11-05")]
    {
        // Pure `fastmcp_rust::auto` consumer path (module-local closure proof).
        use fastmcp_rust::auto::{
            ExtensionHandlerRegistry as AutoHandlers,
            RejectingExtensionNegotiationResolver as AutoResolver,
            ServerBuilder as AutoServerBuilder, ServerCapabilities as AutoCapabilities,
            ServerExtensionDiscovery as AutoDiscovery, ServerInfo as AutoInfo,
        };

        let empty_auto = AutoServerBuilder::new("auto-empty", "0.2.0")
            .without_stats()
            .build();
        let info: &AutoInfo = empty_auto.info();
        let caps: &AutoCapabilities = empty_auto.capabilities();
        assert_eq!(info.name, "auto-empty");
        assert_eq!(info.version, "0.2.0");
        assert!(caps.tools.is_none());
        assert!(!empty_auto.has_tools());
        assert!(!empty_auto.has_resources());
        assert!(!empty_auto.has_prompts());
        #[cfg(feature = "tasks")]
        assert_eq!(
            empty_auto
                .extension_registry_receipt()
                .expect("auto default Tasks receipt")
                .descriptor_count(),
            1
        );
        #[cfg(not(feature = "tasks"))]
        {
            assert!(empty_auto.extension_handler_registry().is_none());
            assert!(empty_auto.extension_registry_receipt().is_none());
        }
        empty_auto.display_stats();

        let full_auto = AutoServerBuilder::new("auto-full", "2.0.0")
            .tool(InspectTool)
            .resource(InspectResource)
            .prompt(InspectPrompt)
            .extension_registry(
                AutoHandlers::new(build_inspect_descriptors()),
                AutoDiscovery {
                    extensions: BTreeMap::new(),
                },
                AutoResolver,
            )
            .expect("auto extension_registry installs cleanly")
            .build();
        assert_eq!(full_auto.info().name, "auto-full");
        assert!(full_auto.capabilities().tools.is_some());
        assert!(full_auto.has_tools());
        assert!(full_auto.has_resources());
        assert!(full_auto.has_prompts());
        assert!(full_auto.extension_handler_registry().is_some());
        let auto_receipt = full_auto
            .extension_registry_receipt()
            .expect("auto extension registry must expose a frozen receipt");
        assert_eq!(
            auto_receipt.descriptor_count(),
            modern_receipt.descriptor_count()
        );
        assert_eq!(
            auto_receipt.digest(),
            modern_receipt.digest(),
            "identical descriptor sets must freeze to identical deterministic digests"
        );

        // Pure `fastmcp_rust::legacy_2024` consumer path.
        use fastmcp_rust::legacy_2024::{
            ServerBuilder as LegacyServerBuilder, ServerCapabilities as LegacyCapabilities,
            ServerInfo as LegacyInfo,
        };

        let empty_legacy = LegacyServerBuilder::new("legacy-empty", "0.3.0")
            .without_stats()
            .build();
        let legacy_info: &LegacyInfo = empty_legacy.info();
        let legacy_caps: &LegacyCapabilities = empty_legacy.capabilities();
        assert_eq!(legacy_info.name, "legacy-empty");
        assert_eq!(legacy_info.version, "0.3.0");
        assert!(legacy_caps.tools.is_none());
        assert!(!empty_legacy.has_tools());
        assert!(!empty_legacy.has_resources());
        assert!(!empty_legacy.has_prompts());
        empty_legacy.display_stats();

        let full_legacy = LegacyServerBuilder::new("legacy-full", "3.0.0")
            .tool(InspectTool)
            .resource(InspectResource)
            .prompt(InspectPrompt)
            .build();
        assert_eq!(full_legacy.info().name, "legacy-full");
        assert!(full_legacy.capabilities().tools.is_some());
        assert!(full_legacy.has_tools());
        assert!(full_legacy.has_resources());
        assert!(full_legacy.has_prompts());
    }
}
