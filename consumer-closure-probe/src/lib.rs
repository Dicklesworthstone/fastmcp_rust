//! Compile-time proof that the published facade is sufficient for the APIs it
//! advertises.
//!
//! There is nothing to run here. A missing re-export makes this crate fail to
//! RESOLVE, exactly as in `crates/fastmcp/tests/public_reexport_closure.rs` --
//! with the one difference that makes this file exist at all: that test lives
//! inside the facade package, so Cargo hands it the facade's own
//! `[dependencies]` and it can resolve a component path the facade re-exports
//! nothing of. This crate's manifest names one dependency, so it cannot.
//!
//! WHAT IS COVERED, and every item here is a position that actually broke.
//!
//! 1. The three handler macros in their async shapes. The prompt and resource
//!    expansions emitted `::fastmcp_server::promote_legacy_prompt_messages`
//!    and `::fastmcp_server::promote_legacy_resource_contents` with a LEADING
//!    `::`, which names an extern crate and bypasses the
//!    `use <facade>::__private::server as fastmcp_server;` alias the same
//!    `quote!` blocks use for everything else; the facade's `__private::server`
//!    listed only the tool helper. So an async `#[prompt]` returning
//!    `Vec<PromptMessage>` and an async `#[resource]` returning `String` --
//!    precisely the two shapes below -- could not expand for a facade-only
//!    consumer. Measured across `crates/fastmcp` at HEAD by pairing each
//!    attribute with the next `fn` line: 57 `#[prompt]` uses of which 7 are
//!    async, and 82 `#[resource]` uses of which 13 are async, plus 9 trybuild
//!    failure cases and one pass case. The 20 ASYNC uses are the affected
//!    population and all of them compiled green throughout -- and 20 is an
//!    upper bound, since the broken arm additionally requires no MRTR resume
//!    parameter and a non-`Final` return. Two of those async prompts and five
//!    of those async resources are in `examples/echo_server.rs`, the binary
//!    the README tells users to run, so the unexpandable arm was in shipped
//!    example code and compiled anyway for exactly the reason this crate
//!    exists.
//! 2. The builder path the README leads with, registering all three handlers.
//! 3. The documented stdio entry point, reached with a caller-supplied `Cx`,
//!    which is the contract: the `Cx` flows down from the consumer's runtime
//!    and this framework never creates one.
//! 4. The two `FinalTaskStore` RETURN positions whose claim wrappers the facade
//!    did not name, so no external store could be written. Return positions are
//!    the stricter case: naming a type is enough to accept one as a parameter
//!    and never enough to produce one, so both constructors are bound here
//!    rather than merely imported.
//! 5. The closure surface `crates/fastmcp/tests/public_reexport_closure.rs`
//!    states in its own header that it cannot prove, because Cargo gives it
//!    the facade's dependencies. Its import list, mirrored where it is
//!    falsifiable.
//! 6. Per-profile facade closure coverage (`bd-m692s`):
//!    - ModernOnly (`--no-default-features`): handler macros, `modern::ServerBuilder`,
//!      `modern::Server::run_stdio_with_cx`, and unconditional facade types with
//!      `legacy-2024-11-05` and `tasks` off.
//!    - `apps`: real `impl McpAppsWireHostEffects` overriding `progress` and
//!      `cancelled`, plus `initialize` override shape and `PeerError` propagation.
//!    - `proxy` (including `--no-default-features --features proxy`, isolating
//!      `proxy` without `legacy-2024-11-05`): constructing a non-empty
//!      `ProxyLegacyPeerNotifications` including `ProgressParams` and
//!      `ProgressMarker`.
//!    - `websocket`: binding `modern::Server::bind_websocket`,
//!      `BoundWebSocketServer`, `WebSocketClient`, `WebSocketListener`,
//!      `AsyncWsClientTransport`, `AsyncWsServerTransport`, and
//!      `WebSocketUpgradeAdmission`.
//!    - `auth-server`: real `impl OidcJwksReadBackVerifier` using
//!      `fastmcp_rust::jose::JwksEndpointReadBack`, plus
//!      `OidcSigningKeyExpiry::new` and external RS256 signer vocabulary.
//! 7. A planted negative behind an off-by-default feature (`planted-negative`),
//!    both globally and per profile, so every profile is known to be able to go
//!    red against a name the facade deliberately withholds under that gate.
//!
//! NO-CLAIM. This is a verification surface and earns no capability credit. It
//! gates one property per profile -- that `fastmcp-rust` alone suffices for the
//! APIs it publishes under that feature set, with the runtime the README
//! instructs a consumer to add treated as consumer-owned rather than as a gap,
//! for the reason recorded at `serve_documented`. It says nothing about runtime
//! behaviour or MCP conformance: resolving a path is not exercising it.

#![forbid(unsafe_code)]

#[cfg(feature = "readme-default")]
use fastmcp_rust::auto::ServerBuilder;
use fastmcp_rust::prelude::*;

// ---------------------------------------------------------------------------
// 1. The three handler macros, in the exact async shapes that were broken.
// ---------------------------------------------------------------------------

#[tool(description = "Echo the input message")]
async fn echo(ctx: &McpContext, message: String) -> McpResult<String> {
    ctx.checkpoint()?;
    Ok(message)
}

/// Async and returning the legacy message vector, which is what selects the
/// `promote_legacy_prompt_messages` arm: the macro emits that call when the
/// handler is async, declares no MRTR resume parameter, and does NOT return a
/// `FinalGetPromptResult`. Change any one of those three and this stops
/// covering the defect it was written for.
#[prompt]
async fn review(code: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text { text: code },
    }]
}

/// The resource counterpart, selecting `promote_legacy_resource_contents`.
#[resource(uri = "probe://notes")]
async fn notes() -> String {
    "notes".to_string()
}

/// Facade-only consumer proof for `#[derive(JsonSchema)]` (with native
/// integers, `Option`, `Vec`, and raw identifiers), relative `self::` typed
/// `output_schema` + `error_mapper`, inline `serde_json::json!` `output_schema`
/// without a direct `serde_json` dependency, and raw-identifier handler/arg
/// names across `#[tool]`, `#[resource]`, and `#[prompt]`.
#[derive(JsonSchema)]
pub struct ProbeSchemaOutput {
    pub count: i32,
    pub total: u64,
    pub note: Option<String>,
    pub items: Vec<u32>,
    pub r#type: String,
}

impl fastmcp_rust::serde::Serialize for ProbeSchemaOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: fastmcp_rust::serde::Serializer,
    {
        use fastmcp_rust::serde::ser::SerializeStruct as _;

        let mut state = serializer.serialize_struct("ProbeSchemaOutput", 5)?;
        state.serialize_field("count", &self.count)?;
        state.serialize_field("total", &self.total)?;
        state.serialize_field("note", &self.note)?;
        state.serialize_field("items", &self.items)?;
        state.serialize_field("type", &self.r#type)?;
        state.end()
    }
}

fn probe_schema_error_mapper(_kind: fastmcp_rust::ToolErrorKind) -> Option<JsonValue> {
    None
}

#[tool(
    defaults(type = "json"),
    output_schema = self::ProbeSchemaOutput,
    error_mapper = self::probe_schema_error_mapper
)]
fn r#type(r#type: String) -> McpResult<self::ProbeSchemaOutput> {
    Ok(self::ProbeSchemaOutput {
        count: 1,
        total: 1,
        note: None,
        items: vec![1],
        r#type,
    })
}

#[tool(output_schema = serde_json::json!({
    "type": "object",
    "properties": { "ok": { "type": "boolean" } },
    "required": ["ok"]
}))]
fn probe_inline_output_schema() -> JsonValue {
    fastmcp_rust::json!({ "ok": true })
}

#[resource(uri = "probe://items/{type}")]
fn r#match(r#type: String) -> String {
    r#type
}

#[prompt(defaults(type = "brief"))]
fn r#in(r#type: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text { text: r#type },
    }]
}

// ---------------------------------------------------------------------------
// 2. The builder path the README documents, with all three handlers attached.
// ---------------------------------------------------------------------------

/// Never called. Type-checking it is the whole point: the three generated
/// handler types must satisfy the facade's own `ToolHandler`, `PromptHandler`
/// and `ResourceHandler` bounds through paths a consumer can name.
#[cfg(feature = "readme-default")]
pub fn build_server() -> fastmcp_rust::auto::Server {
    ServerBuilder::new("consumer-closure-probe", "0.13.0")
        .tool(Echo)
        .prompt(ReviewPrompt)
        .resource(NotesResource)
        .instructions("Consumer-closure probe; not a shipped server.")
        .build()
}

/// ModernOnly counterpart, compiled unconditionally — including under
/// `--no-default-features` where `legacy-2024-11-05` and `tasks` are both off.
pub fn build_modern_server() -> fastmcp_rust::modern::Server {
    let _ = ProbeSchemaOutput::json_schema();
    fastmcp_rust::modern::ServerBuilder::new("consumer-closure-probe-modern", "0.13.0")
        .tool(Echo)
        .tool(Type)
        .tool(ProbeInlineOutputSchema)
        .prompt(ReviewPrompt)
        .prompt(InPrompt)
        .resource(NotesResource)
        .resource(MatchResource)
        .instructions("ModernOnly consumer-closure probe; not a shipped server.")
        .build()
}

// ---------------------------------------------------------------------------
// 3. The documented stdio entry point.
// ---------------------------------------------------------------------------

/// THERE IS NO FACADE ROUTE TO THE RUNTIME, AND THAT IS DELIBERATE. My first
/// draft of this file aliased `fastmcp_rust::asupersync::runtime::RuntimeBuilder`
/// on the theory that a single-dependency consumer needs one. It does not
/// resolve: `pub use asupersync;` at crates/fastmcp/src/lib.rs:242 is
/// `#[cfg(feature = "testing-lab")]`, and its own comment says production
/// callers "receive `Cx` directly from this facade and do not need a
/// test-internals runtime dependency". The README agrees from the other side,
/// pinning `asupersync = "=0.7.0"` with defaults off in the consumer's manifest. So the
/// runtime is a CONSUMER-OWNED dependency by design, resolved through the
/// consumer's own extern prelude, and therefore not a facade closure property
/// and not probeable from here. Recorded rather than deleted because the
/// absence looks exactly like the gaps this crate hunts, and the next reader
/// should not have to re-derive that it is not one.
///
/// What IS a facade property is that a consumer can name `Cx` and hand one
/// down, which is the documented contract. This function does that and nothing
/// else; `run_stdio_with_cx` returns `!`, which coerces here exactly as it
/// does in the README's own `main`.
#[cfg(feature = "readme-default")]
pub async fn serve_documented(cx: &Cx) {
    build_server().run_stdio_with_cx(cx).await
}

/// ModernOnly stdio entry point, compiled unconditionally including under
/// `--no-default-features`.
pub async fn serve_modern_documented(cx: &Cx) {
    build_modern_server().run_stdio_with_cx(cx).await
}

// ---------------------------------------------------------------------------
// 4. The `FinalTaskStore` return positions.
// ---------------------------------------------------------------------------

/// Binds both claim constructors at their published paths. The coercion to a
/// `fn` pointer is what fixes `impl Into<String>` to `String`, which is what
/// makes the binding type-check; it is also why this is a stronger check than
/// an import, since a sealed witness with no public constructor would fail
/// here and pass a mere `use`.
#[cfg(feature = "readme-default")]
pub fn task_store_return_positions() {
    use fastmcp_rust::{
        FinalTaskAcceptedInputClaim, FinalTaskId, FinalTaskInitialWorkClaim,
        FinalTaskInputResponses, FinalTaskWorkDescriptor,
    };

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
}

// ---------------------------------------------------------------------------
// 5. The closure surface the in-package test states it cannot prove.
// ---------------------------------------------------------------------------
//
// `crates/fastmcp/tests/public_reexport_closure.rs` names these paths and says
// so in its own header: "Integration targets can also see the crate's regular
// dependencies, so this does not prove that `fastmcp_core` and
// `fastmcp_protocol` are unreachable by some other route." Here they are where
// that is falsifiable. Only the NAMES and SIGNATURE SHAPES are mirrored; that
// file's eighteen test bodies already execute in the workspace, and copying
// them would make this crate a second integration suite.

use fastmcp_rust::http_auth::dpop::{DpopClientError, DpopError, DpopKey, DpopSession};
use fastmcp_rust::http_auth::sampling::{SamplingRunLimits, SamplingToolLoopLimits};
use fastmcp_rust::http_auth::{CanonicalHttpUrl, PartitionAuthorization};
use fastmcp_rust::partition::{CredentialStoreKey, DurableOwnerKey, PartitionDescriptor};
// `ProcessGenerationGuard` is named at the facade ROOT, not through a
// `runtime` module. The module forward was removed because FND-01's facade
// route pattern forbids `runtime` by name; the identity types it declares are
// forwarded individually instead, and this import is the consumer-side proof
// that the replacement still closes the guard parameter below.
use fastmcp_rust::ProcessGenerationGuard;

/// A name that cannot be reached through the facade makes this fail to
/// resolve, which is the entire assertion. Parameters are underscore-prefixed
/// because nothing here is meant to run.
pub fn facade_closure_signatures(
    _url: &CanonicalHttpUrl,
    _authorization: &PartitionAuthorization,
    _descriptor: &PartitionDescriptor,
    _store: &CredentialStoreKey,
    _owner: &DurableOwnerKey,
    _guard: &ProcessGenerationGuard,
    _session: &DpopSession,
    _loop_limits: &SamplingToolLoopLimits,
    _run_limits: &SamplingRunLimits,
) {
}

/// The positions where naming is not enough. `CredentialStoreKey` is
/// obtainable ONLY through `derive` and is never returned by a reachable
/// method -- which is the reason `partition` is forwarded as a module and the
/// process-generation types are forwarded by name, stated in the comment above
/// that forward in `crates/fastmcp/src/lib.rs` -- so a consumer must be able to
/// WRITE the parameter types. Binding the constructors as fn pointers fixes
/// those types; a bare `use` would pass even if they were unusable.
pub fn constructors_are_callable() {
    let _derive: fn(
        &PartitionDescriptor,
        &str,
        &str,
        &str,
    ) -> Result<CredentialStoreKey, fastmcp_rust::SealedAdmissionKeyError> =
        CredentialStoreKey::derive;
    let _generate: fn() -> Result<DpopKey, DpopError> = DpopKey::generate;
}

/// Reading a proof failure forces the inner error type to be nameable, which a
/// `let` binding cannot infer away.
pub fn proof_failure_is_nameable(error: &DpopClientError) -> Option<&DpopError> {
    match error {
        DpopClientError::Proof(inner) => Some(inner),
        _ => None,
    }
}

/// The SERVER half of the continuation-replay contract, which this crate could
/// not name until the facade forwarded it.
///
/// `http_auth::rpc::interaction::recovery::ContinuationReplayContract` was
/// already reachable here and its own doc says the native server's
/// `ContinuationReplayMiddleware` is what supplies the contract -- so a
/// consumer could declare a trusted replay deployment and had no way to build
/// the journal that makes the declaration true. Binding the authority
/// constructor as an fn pointer is the part that matters: it fixes all three
/// parameter types, so this fails to resolve if any of
/// `ContinuationPartitionKey` (through the forwarded `partition` module),
/// `PartitionAuthorization` (through `http_auth`) or `McpRequestCancellation`
/// stops being writable through the facade. A bare `use` would pass while the
/// constructor remained uncallable, which is the exact defect shape this crate
/// exists to catch.
pub fn continuation_replay_is_installable_through_the_facade() {
    use fastmcp_rust::partition::ContinuationPartitionKey;
    use fastmcp_rust::{
        ContinuationReplayAuthority, ContinuationReplayLimits, ContinuationReplayMiddleware,
    };

    let _authority: fn(
        ContinuationPartitionKey,
        fastmcp_rust::http_auth::PartitionAuthorization,
        fastmcp_rust::McpRequestCancellation,
    ) -> ContinuationReplayAuthority = ContinuationReplayAuthority::new;

    let _limits: fn(
        usize,
        usize,
        usize,
        usize,
        std::time::Duration,
    ) -> Result<ContinuationReplayLimits, fastmcp_rust::McpError> = ContinuationReplayLimits::new;

    fn journal_is_a_middleware<M: fastmcp_rust::Middleware + 'static>() {}
    journal_is_a_middleware::<ContinuationReplayMiddleware>();
}

/// All three MRTR input kinds can be answered through the facade.
///
/// Function pointers bind every payload type, proving callers can construct
/// responses and resume roots input without component dependencies or a gated
/// legacy namespace. Naming only `MrtrInputResponse` would not prove this.
///
/// Modern form and URL requests use the same final descriptor exposed to
/// client resolvers. The legacy request constructor remains reachable too.
pub fn mrtr_elicitation_is_answerable_through_the_facade() {
    use fastmcp_rust::{
        ElicitRequestParams, ElicitResult, FinalCreateMessageResult,
        FinalEmbeddedElicitationParams, FinalEmbeddedRootsListResult, McpResult,
        MrtrCompletedInputs, MrtrInputRequest, MrtrInputResponse,
    };

    let _elicitation: fn(ElicitResult) -> McpResult<MrtrInputResponse> =
        MrtrInputResponse::elicitation;
    let _sampling: fn(FinalCreateMessageResult) -> McpResult<MrtrInputResponse> =
        MrtrInputResponse::sampling;
    let _roots: fn(FinalEmbeddedRootsListResult) -> McpResult<MrtrInputResponse> =
        MrtrInputResponse::roots;
    let _roots_result: fn(&MrtrInputResponse) -> McpResult<FinalEmbeddedRootsListResult> =
        MrtrInputResponse::roots_result;
    let _completed_roots: fn(
        &MrtrCompletedInputs,
        &str,
    ) -> McpResult<Option<FinalEmbeddedRootsListResult>> = MrtrCompletedInputs::roots;

    let _final_elicitation: fn(FinalEmbeddedElicitationParams) -> McpResult<MrtrInputRequest> =
        MrtrInputRequest::final_elicitation;
    let _legacy_elicitation: fn(ElicitRequestParams) -> MrtrInputRequest =
        MrtrInputRequest::legacy_elicitation;
}

// ---------------------------------------------------------------------------
// 6. The planted negative: proof that this crate can go red.
// ---------------------------------------------------------------------------
//
// NOT WHAT bd-jwvfb'S ITEM 4 LITERALLY ASKS FOR, and the difference is
// recorded rather than glossed. That item (which I wrote) says to delete
// `promote_legacy_prompt_messages` from the facade's `__private::server` list
// and show this crate fail. Executing it means transiently breaking
// `crates/fastmcp/src/lib.rs` in a shared worktree where another lane can and
// does commit whatever it finds -- so the test for the defect could reintroduce
// the defect for every consumer. Both negatives below therefore live in THIS
// crate, behind an off-by-default feature, so the broken state is a separate
// reproducible run rather than a window of broken shared state.
//
// They are not the same experiment as the literal version, and they are not
// interchangeable with each other.

/// POSITIVE. All three helpers resolve through the path the handler macros
/// actually address. `Vec::new()` infers its element type from each parameter,
/// so no return type is named -- deliberately, since naming them would test
/// the protocol re-exports instead of the one thing under test.
pub fn promote_helpers_resolve_through_the_facade() {
    let _ = fastmcp_rust::__private::server::promote_legacy_tool_content(Vec::new());
    let _ = fastmcp_rust::__private::server::promote_legacy_resource_contents(Vec::new());
    let _ = fastmcp_rust::__private::server::promote_legacy_prompt_messages(Vec::new());
}

/// POSITIVE — THE SHIPPED JWT RESOURCE VERIFIERS ARE INSTALLABLE BY A CONSUMER.
///
/// `fastmcp-server/providers/mod.rs` documents these types with a
/// `use fastmcp_rust::providers::{...}` example, so the component crate has
/// been advertising a facade route since 2026-10-14. Until the facade gained
/// its `jwt-resource-auth` forwarding equation that route did not exist, and
/// the failure was at the MANIFEST layer, not the name layer: Cargo refused to
/// resolve `fastmcp-rust/jwt-resource-auth` and listed the fourteen features
/// the facade did declare. That refusal is this function's planted negative and
/// it needs no build to reproduce — remove the equation and `cargo metadata`
/// alone fails.
///
/// The last two lines are the claim that matters. Naming a type only proves it
/// is reachable; replicating the exact bound `TokenAuthProvider::new` demands
/// (`V: TokenVerifier + 'static`, `fastmcp-server/src/auth.rs:611`) proves the
/// shipped verifiers can actually be INSTALLED through the facade's own trait
/// as a consumer sees it. Those are different facts and only the second one is
/// the capability.
///
/// NO-CLAIM: this is a type-level proof. It does not run an RS256 verification,
/// and it says nothing about whether either verifier is correct — the 23 tests
/// inside those two modules are a separate question this probe cannot reach.
#[cfg(feature = "jwt-provider-reachable")]
pub fn jwt_resource_providers_install_through_the_facade() {
    use fastmcp_rust::providers::{
        GuardedJwksSource, GuardedJwtResourceVerifier, IntrospectionAdmissionPool,
        IntrospectionError, IntrospectionPolicy, IntrospectionVerifier, JwksFetchAdmissionPool,
        JwksRefreshError, JwksRefreshOutcome, JwksRefreshPolicy, JwtResourceAuthError,
        JwtResourcePolicy, JwtResourceVerifier, ManagedJwtResourceVerifier,
    };

    // Every name `providers/mod.rs` advertises under `jwt-resource-auth`, so the
    // whole re-exported surface has to close rather than just two verifiers.
    let _: Option<JwtResourceAuthError> = None;
    let _: Option<JwtResourcePolicy> = None;
    let _: Option<JwksRefreshPolicy> = None;
    let _: Option<JwksRefreshOutcome> = None;
    let _: Option<JwksRefreshError> = None;
    let _: Option<JwksFetchAdmissionPool> = None;
    let _: Option<GuardedJwksSource> = None;
    let _: Option<IntrospectionPolicy> = None;
    let _: Option<IntrospectionAdmissionPool> = None;
    let _: Option<IntrospectionError> = None;

    fn installs_as_a_token_verifier<V: fastmcp_rust::TokenVerifier + 'static>() {}
    installs_as_a_token_verifier::<JwtResourceVerifier>();
    installs_as_a_token_verifier::<ManagedJwtResourceVerifier>();
    installs_as_a_token_verifier::<GuardedJwtResourceVerifier>();
    installs_as_a_token_verifier::<IntrospectionVerifier>();
}

// ---------------------------------------------------------------------------
// 6b. Per-profile facade closure coverage (`bd-m692s`).
// ---------------------------------------------------------------------------

/// POSITIVE (`apps`) — real `impl McpAppsWireHostEffects` OVERRIDING `progress`
/// and `cancelled`, plus real `impl McpAppsWireHostPolicy` OVERRIDING
/// `initialize` by delegating to `McpAppsWireHostConfiguration::initialize_result`
/// through the facade alone (`bd-ajunk`).
///
/// Mirrors `crates/fastmcp/tests/public_reexport_closure.rs:367-485` in a
/// single-dependency consumer where `fastmcp-protocol` is absent from the
/// extern prelude. Importing the trait alone is insufficient: the defect fixed
/// in `fe6bbdab` was that overriding these defaulted methods was unwritable
/// without naming six types in `fastmcp_rust::mcp_apps_bridge`, and the defect
/// fixed in `bd-ajunk` was that `McpAppsWireHostConfiguration::initialize_result`
/// was private so external `initialize` overrides could not delegate to it.
#[cfg(feature = "apps")]
#[allow(clippy::unused_async_trait_impl, clippy::no_effect_underscore_binding)]
pub fn apps_embedder_hooks_override_through_the_facade() {
    use fastmcp_rust::mcp_apps_bridge::{
        McpAppsCancelledControlParams, McpAppsCapabilityMarker, McpAppsJsonRpcError,
        McpAppsJsonRpcRequestId, McpAppsPinnedInitializeParams, McpAppsPinnedInitializeResult,
        McpAppsProgressControlParams, McpAppsRoutedMethod,
    };
    use fastmcp_rust::{
        Cx, JsonValue, McpAppsHostError, McpAppsHostRequestOutcome, McpAppsWireHostConfiguration,
        McpAppsWireHostEffects, McpAppsWireHostPolicy, McpError, McpRequestCancellation,
    };

    struct ProbeAppsEffects;

    impl McpAppsWireHostEffects for ProbeAppsEffects {
        async fn progress(
            &mut self,
            _request_id: &McpAppsJsonRpcRequestId,
            _params: &McpAppsProgressControlParams,
        ) -> Result<(), McpAppsHostError> {
            Ok(())
        }

        fn cancelled(
            &mut self,
            _cx: &Cx,
            _request_id: &McpAppsJsonRpcRequestId,
            _params: &McpAppsCancelledControlParams,
        ) -> Result<(), McpAppsHostError> {
            Ok(())
        }
    }

    struct ProbeAppsPolicy;

    impl McpAppsWireHostPolicy for ProbeAppsPolicy {
        async fn initialize(
            &mut self,
            _params: &McpAppsPinnedInitializeParams,
            configuration: &McpAppsWireHostConfiguration,
        ) -> McpAppsPinnedInitializeResult {
            let mut prepared = configuration.initialize_result();
            prepared.host_capabilities.logging = Some(McpAppsCapabilityMarker {});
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
                "probe-unused",
            )))
        }
    }

    let _init_result: fn(&McpAppsWireHostConfiguration) -> McpAppsPinnedInitializeResult =
        McpAppsWireHostConfiguration::initialize_result;

    fn effects_impl_is_accepted<E: McpAppsWireHostEffects>() {}
    effects_impl_is_accepted::<ProbeAppsEffects>();

    fn policy_impl_is_accepted<P: McpAppsWireHostPolicy>() {}
    policy_impl_is_accepted::<ProbeAppsPolicy>();

    let _peer_error = |outcome: McpAppsHostRequestOutcome| -> Option<McpAppsJsonRpcError> {
        match outcome {
            McpAppsHostRequestOutcome::PeerError(err) => Some(err),
            _ => None,
        }
    };
}

/// POSITIVE (`proxy`, including `--no-default-features --features proxy`) —
/// CONSTRUCTS a `ProxyLegacyPeerNotifications` from its three public fields,
/// including a concrete `ProgressParams` element.
///
/// Covers both `2d5bd730` (`ProxyLegacyPeerNotifications` return-position
/// constructibility) and the cross-profile `9cf3a4ca` defect (`ProgressParams`
/// previously gated on `legacy-2024-11-05` while demanded by `proxy`-gated
/// `ProxyBackend::take_legacy_peer_notifications`). Under
/// `--no-default-features --features proxy`, `legacy-2024-11-05` is OFF, so
/// this function compiles only because the facade exports `ProgressParams`
/// under `proxy` itself.
#[cfg(feature = "proxy")]
pub fn proxy_legacy_peer_notifications_and_progress_params_through_the_facade()
-> fastmcp_rust::ProxyLegacyPeerNotifications {
    use fastmcp_rust::{
        LoggingLevel, ProgressMarker, ProgressParams, ProxyBackend, ProxyLegacyPeerNotifications,
    };

    fn backend_trait_is_nameable<B: ProxyBackend>() {}
    let _ = backend_trait_is_nameable::<fastmcp_rust::Client>;
    let _: Option<fastmcp_rust::ProxyClient> = None;

    ProxyLegacyPeerNotifications {
        updated_uris: vec!["probe://resource".to_owned()],
        log_messages: vec![(LoggingLevel::Warning, fastmcp_rust::json!({"msg": "probe"}))],
        progress: vec![ProgressParams {
            progress_marker: ProgressMarker::from("probe-progress"),
            progress: 0.5,
            total: Some(1.0),
            message: Some("in-flight".to_owned()),
        }],
    }
}

/// POSITIVE (`websocket`) — binds the experimental WebSocket listener,
/// transport, and policy-pinned `modern::Server::bind_websocket` surface
/// through the facade alone.
#[cfg(feature = "websocket")]
pub async fn websocket_server_and_client_closure_through_the_facade(
    cx: &Cx,
) -> McpResult<fastmcp_rust::BoundWebSocketServer> {
    use fastmcp_rust::transport::websocket::WebSocketListener as TransportWebSocketListener;
    use fastmcp_rust::{
        AsyncWsClientTransport, AsyncWsServerTransport, WebSocketClient, WebSocketListener,
        WebSocketNonquiescentShutdown, WebSocketResponse, WebSocketServerShutdown,
        WebSocketUpgradeAdmission,
    };

    let _: Option<WebSocketListener> = None;
    let _: Option<TransportWebSocketListener> = None;
    let _: Option<WebSocketUpgradeAdmission> = None;
    let _: Option<WebSocketResponse> = None;
    let _: Option<WebSocketServerShutdown> = None;
    let _: Option<WebSocketNonquiescentShutdown> = None;
    let _: Option<AsyncWsClientTransport<()>> = None;
    let _: Option<AsyncWsServerTransport<()>> = None;
    let _: Option<WebSocketClient<std::io::Cursor<Vec<u8>>>> = None;

    build_modern_server()
        .bind_websocket(cx, "127.0.0.1:0")
        .await
}

/// POSITIVE (`auth-server`) — real `impl OidcJwksReadBackVerifier` using
/// `fastmcp_rust::jose::JwksEndpointReadBack`, plus `OidcSigningKeyExpiry::new`
/// and external RS256 signer vocabulary through the facade alone.
#[cfg(feature = "auth-server")]
#[allow(clippy::no_effect_underscore_binding)]
pub fn auth_server_oidc_readback_verifier_and_jose_closure() {
    use std::future::Future;
    use std::pin::Pin;

    use fastmcp_rust::jose::{
        CanonicalRs256PublicJwks, ExternalRs256SignDisposition, ExternalRs256Signer,
        ExternalRs256SignerBackend, ExternalRs256SigningRequest, JwksEndpointReadBack,
        JwsSigningError,
    };
    use fastmcp_rust::server::oidc::{
        OidcError, OidcJwksReadBackVerifier, OidcSigningActivationStatus,
        OidcSigningActivationStoreRecord, OidcSigningKeyExpiry,
    };

    struct ProbeReadBackVerifier;

    impl OidcJwksReadBackVerifier for ProbeReadBackVerifier {
        fn read_back<'a>(
            &'a self,
            _cx: &'a Cx,
            _endpoints: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<Vec<JwksEndpointReadBack>, OidcError>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    struct ProbeExternalSignerBackend;

    impl ExternalRs256SignerBackend for ProbeExternalSignerBackend {
        fn sign<'a>(
            &'a self,
            _cx: &'a Cx,
            _request: ExternalRs256SigningRequest,
        ) -> Pin<Box<dyn Future<Output = ExternalRs256SignDisposition> + Send + 'a>> {
            Box::pin(std::future::pending())
        }
    }

    fn verifier_is_accepted<V: OidcJwksReadBackVerifier>() {}
    verifier_is_accepted::<ProbeReadBackVerifier>();

    fn signer_backend_is_accepted<B: ExternalRs256SignerBackend>() {}
    signer_backend_is_accepted::<ProbeExternalSignerBackend>();

    let _expiry_ctor: fn(i64, Vec<u8>) -> Result<OidcSigningKeyExpiry, OidcError> =
        OidcSigningKeyExpiry::new;
    let _: Option<ExternalRs256Signer> = None;
    let _: Option<CanonicalRs256PublicJwks> = None;
    let _: Option<JwsSigningError> = None;
    let _: Option<OidcSigningActivationStatus> = None;
    let _: Option<OidcSigningActivationStoreRecord> = None;
}

/// Unconditional external consumer closure for origin-guarded secured HTTP and
/// native HTTPS server surfaces (`modern::SecuredHttpServer`, `HttpSecurityPolicy`,
/// `SecuredHttpIoLimits`, and `HttpOperatorHandle::begin_drain`).
pub async fn probe_secured_http_and_https_facade_closure(cx: &Cx) -> McpResult<()> {
    use fastmcp_rust::http_admission::HttpEndpointConfig as AdmissionEndpointConfig;
    use fastmcp_rust::modern::{
        HttpAdmissionLimits, HttpSecurityPolicy, SecuredHttpIoLimits, SecuredHttpServer,
        ServerBuilder,
    };

    let limits =
        HttpAdmissionLimits::new(32, 16 * 1024, 64 * 1024).expect("bounded admission limits");
    let endpoint = AdmissionEndpointConfig::new("/mcp", limits).expect("admission endpoint");
    let policy = HttpSecurityPolicy::new(endpoint, "http://mcp.example.test", vec![])
        .expect("security policy");
    let io_limits = SecuredHttpIoLimits::new(
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(5),
    )?
    .with_handshake_timeout(std::time::Duration::from_secs(5))?;

    let bound: SecuredHttpServer = ServerBuilder::new("secured-probe", "0.13.0")
        .rate_limiting(fastmcp_rust::modern::RateLimitingMiddleware::new(10.0))
        .response_caching(fastmcp_rust::modern::ResponseCachingMiddleware::new())
        .log_timestamps(false)
        .log_targets(false)
        .log_file_line(false)
        .plain_mode()
        .build()
        .bind_secured_http(cx, "127.0.0.1:0", policy)
        .await?
        .with_io_limits(io_limits);
    let _is_https: bool = bound.is_https();
    let _addr = bound.local_addr()?;
    let operator = bound.operator_handle();
    let _ = operator.begin_drain();
    let _shutdown = bound.serve(cx).await?;
    Ok(())
}

/// A retained Tasks observation handle is usable through the public facade
/// without exposing the store, protocol records, or application callbacks.
#[cfg(feature = "readme-default")]
pub fn probe_task_operator_facade_closure(
    runtime: &fastmcp_rust::FinalTaskRuntime,
) -> Result<Option<fastmcp_rust::OperatorTaskSnapshot>, fastmcp_rust::OperatorSnapshotError> {
    use fastmcp_rust::{OperatorSnapshotSource, TaskOperatorHandle};

    let _: Option<fastmcp_rust::OperatorTaskStates> = None;
    let _: Option<fastmcp_rust::OperatorTaskStorage> = None;
    let _: Option<fastmcp_rust::OperatorTaskExecution> = None;
    let _: Option<fastmcp_rust::OperatorTaskRetention> = None;
    let _: Option<fastmcp_rust::OperatorTaskStore> = None;
    let handle: Option<TaskOperatorHandle> = runtime.task_operator_handle();
    handle.map(|handle| handle.operator_snapshot()).transpose()
}

/// External consumer closure for the opt-in `enterprise-auth` profile:
/// verifies `EnterpriseExchangeDriver` and its companion secret/token/observation
/// types are nameable through `fastmcp_rust` alone.
#[cfg(feature = "enterprise-auth")]
pub fn probe_enterprise_auth_facade_closure() {
    use fastmcp_rust::http_auth::enterprise::http::{
        ENTERPRISE_AUTHORIZATION_EXTENSION_ID, EnterpriseHttpPolicy, EnterpriseHttpPolicyError,
    };
    use fastmcp_rust::http_auth::enterprise::response::{
        EnterpriseAuthorizationStage, EnterpriseBoundAccessToken, EnterpriseClientSecret,
        EnterpriseExchangeDriver, EnterpriseExchangeError, EnterpriseExchangeObservation,
        EnterpriseHttpAuthorization, EnterpriseHttpAuthorizationOutcome,
    };

    let _secret_ctor: fn(String) -> Result<EnterpriseClientSecret, EnterpriseExchangeError> =
        EnterpriseClientSecret::try_new;
    let _: Option<EnterpriseExchangeDriver> = None;
    let _: Option<EnterpriseBoundAccessToken> = None;
    let _: Option<EnterpriseExchangeObservation> = None;
    let _: Option<EnterpriseAuthorizationStage> = None;
    let _: Option<EnterpriseHttpAuthorization<'_>> = None;
    let _: Option<EnterpriseHttpAuthorizationOutcome> = None;
    let _: Option<EnterpriseHttpPolicy> = None;
    let _: Option<EnterpriseHttpPolicyError> = None;
    let _: &str = ENTERPRISE_AUTHORIZATION_EXTENSION_ID;
    let _: Option<fastmcp_rust::EnterpriseAuthProvider> = None;
    let _: Option<fastmcp_rust::EnterpriseResourceConfiguration> = None;
    let _: Option<fastmcp_rust::EnterpriseResourcePolicy> = None;
    let _: Option<fastmcp_rust::EnterpriseResourceError> = None;
}

/// A facade-only consumer can compose protected code redemption, assertion
/// reservation and both token exchanges under one caller-owned operation.
#[cfg(feature = "enterprise-auth")]
pub async fn probe_enterprise_http_authorization_consumer(
    cx: &fastmcp_rust::Cx,
    driver: &fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeDriver,
    grant: fastmcp_rust::http_auth::enterprise::oidc::OidcCodeGrant,
    authorization: fastmcp_rust::http_auth::enterprise::response::EnterpriseHttpAuthorization<'_>,
    received_at: std::time::SystemTime,
) -> Result<
    fastmcp_rust::http_auth::enterprise::response::EnterpriseHttpAuthorizationOutcome,
    fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeError,
> {
    driver
        .authorize_http_with_provider(cx, grant, authorization, received_at)
        .await
}

/// Resource-side enterprise admission reaches the ordinary public auth hook.
#[cfg(feature = "enterprise-auth")]
pub fn probe_enterprise_resource_provider_consumer(
    policy: &fastmcp_rust::EnterpriseResourcePolicy,
    verifier: fastmcp_rust::providers::JwtResourceVerifier,
) -> Result<fastmcp_rust::modern::ServerBuilder, fastmcp_rust::EnterpriseResourceError> {
    let provider = policy.provider(verifier)?;
    Ok(
        fastmcp_rust::modern::ServerBuilder::new("enterprise-resource", "1")
            .auth_provider(provider),
    )
}

/// The exchange result reaches the real era-pinned HTTP builder without
/// extracting a raw token or inventing a protocol extension descriptor.
#[cfg(feature = "enterprise-auth")]
pub fn probe_enterprise_http_credential_consumer(
    token: fastmcp_rust::http_auth::enterprise::response::EnterpriseBoundAccessToken,
    policy: &fastmcp_rust::http_auth::enterprise::http::EnterpriseHttpPolicy,
    now: std::time::Instant,
    wall_now: std::time::SystemTime,
) -> Result<
    fastmcp_rust::modern::ClientBuilder,
    fastmcp_rust::http_auth::enterprise::http::EnterpriseHttpPolicyError,
> {
    let credential = token.into_http_credential(policy, now, wall_now)?;
    Ok(fastmcp_rust::modern::ClientBuilder::new().http_bearer_credential(credential))
}

/// External facade-only closure for the SAML 2.0 enterprise branch: proves a
/// downstream consumer depending solely on `fastmcp_rust` can admit SAML
/// metadata/assertions, run Stage 1 & Stage 2 exchanges with protected
/// credentials bound to `SamlSubjectMappingTable::snapshot()`, bind the
/// resulting `SamlBoundAccessToken` into `EnterpriseHttpPolicy`, and hand the
/// policy-bound credential straight to `modern::ClientBuilder`.
#[cfg(feature = "enterprise-auth")]
#[allow(clippy::too_many_arguments)]
pub async fn probe_enterprise_saml_http_credential_consumer(
    cx: &fastmcp_rust::Cx,
    driver: &fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeDriver,
    grant: fastmcp_rust::http_auth::enterprise::saml::VerifiedSamlAssertionGrant,
    idp_provider: &fastmcp_rust::http_auth::enterprise::credentials::EnterpriseClientCredentialProvider,
    ras_provider: &fastmcp_rust::http_auth::enterprise::credentials::EnterpriseClientCredentialProvider,
    id_jag_keys: &fastmcp_rust::http_auth::enterprise::verification::IdJagVerificationKeys,
    mappings: &fastmcp_rust::http_auth::enterprise::saml::SamlSubjectMappingTable,
    policy: &fastmcp_rust::http_auth::enterprise::http::EnterpriseHttpPolicy,
    now_monotonic: std::time::Instant,
    wall_now: std::time::SystemTime,
) -> Result<
    Option<fastmcp_rust::modern::ClientBuilder>,
    fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeError,
> {
    use fastmcp_rust::http_auth::enterprise::response::EnterpriseResponseOutcome;
    use fastmcp_rust::http_auth::enterprise::saml::{
        EnterpriseAuthBranch, EnterpriseBranchReadiness, NormalizedEnterpriseIdentity,
        PreexistingSamlSubjectMapping, SamlAssertionReplayGuard, SamlIdentityProviderPolicy,
        SamlVerificationKeys,
    };
    use fastmcp_rust::http_auth::enterprise::verification::{
        ResourceTenantExpectation, TenantExpectation,
    };

    let _: Option<EnterpriseAuthBranch> = None;
    let _: Option<EnterpriseBranchReadiness> = None;
    let _: Option<NormalizedEnterpriseIdentity> = None;
    let _: Option<PreexistingSamlSubjectMapping> = None;
    let _: Option<SamlAssertionReplayGuard> = None;
    let _: Option<SamlIdentityProviderPolicy> = None;
    let _: Option<SamlVerificationKeys> = None;

    let (stage1, _) = driver
        .exchange_saml_grant_for_id_jag_with_provider(
            cx,
            grant,
            idp_provider,
            mappings.snapshot(),
            id_jag_keys,
            TenantExpectation::SingleTenant,
            ResourceTenantExpectation::SingleTenant,
            None,
            wall_now,
        )
        .await?;
    let EnterpriseResponseOutcome::Success { value: id_jag, .. } = stage1 else {
        return Ok(None);
    };
    let (stage2, _) = driver
        .exchange_saml_id_jag_for_access_token_with_provider(
            cx,
            id_jag,
            mappings,
            mappings.snapshot_digest(),
            ras_provider,
            mappings.snapshot(),
            wall_now,
        )
        .await?;
    let EnterpriseResponseOutcome::Success { value: token, .. } = stage2 else {
        return Ok(None);
    };
    let Ok(credential) = token.into_http_credential(policy, now_monotonic, wall_now) else {
        return Ok(None);
    };
    Ok(Some(
        fastmcp_rust::modern::ClientBuilder::new().http_bearer_credential(credential),
    ))
}

/// External facade-only closure for crash-safe file-backed Task persistence:
/// proves `FileFinalTaskStore`, `FileFinalTaskStoreConfig`, and
/// `FinalTaskRuntime::open_file_store` wire straight into `modern::ServerBuilder`
/// through `fastmcp_rust` alone.
#[cfg(feature = "readme-default")]
pub fn probe_file_final_task_store_facade_closure(
    dir_path: &std::path::Path,
) -> fastmcp_rust::McpResult<(
    fastmcp_rust::modern::ServerBuilder,
    std::sync::Arc<fastmcp_rust::FileFinalTaskStore>,
)> {
    let (runtime, store) = fastmcp_rust::FinalTaskRuntime::open_file_store(
        dir_path,
        fastmcp_rust::FileFinalTaskStoreConfig::default(),
        fastmcp_rust::FinalTaskRuntimeConfig::new(60_000, Some(100))?,
        std::sync::Arc::new(|_| {}),
    )?;
    let builder = fastmcp_rust::modern::ServerBuilder::new("durable-tasks-server", "1.0.0")
        .final_tasks(runtime)
        .map_err(|err: fastmcp_rust::ServerExtensionConfigurationError| {
            fastmcp_rust::McpError::invalid_params(err.to_string())
        })?;
    Ok((builder, store))
}

/// External facade-only closure for bounded durable Task recovery inventory and
/// explicit host reauthorization (`e1d58526` + `cfb85517`): proves
/// `FileFinalTaskStore::reauthorization_page`, `FileTaskReauthorizationPage`,
/// `modern::Server::reauthorize_file_task`, and `auto::Server::reauthorize_file_task`
/// are completely reachable through `fastmcp_rust` alone.
#[cfg(feature = "readme-default")]
pub fn probe_file_task_reauthorization_facade_closure(
    store: &fastmcp_rust::FileFinalTaskStore,
    modern_server: &fastmcp_rust::modern::Server,
    auto_server: &fastmcp_rust::auto::Server,
) -> fastmcp_rust::McpResult<(usize, usize, Option<fastmcp_rust::FinalTaskSnapshot>)> {
    let page: fastmcp_rust::FileTaskReauthorizationPage = store.reauthorization_page(None, 16)?;
    let inspected = page.inspected_records();
    let retained = page.retained_payload_bytes();
    let _next: Option<&fastmcp_rust::FinalTaskId> = page.next_after();
    let mut last = None;
    for reviewed in page.snapshots() {
        if let Some(admitted) = modern_server.reauthorize_file_task(store, reviewed)? {
            last = Some(admitted);
        } else {
            last = auto_server.reauthorize_file_task(store, reviewed)?;
        }
    }
    Ok((inspected, retained, last))
}

/// External facade-only closure for durable SAML replay reservation, two-stage
/// reserved SAML-to-ID-JAG-to-access-token exchange, reviewed SAML subject
/// mapping, and `EnterpriseHttpPolicy` HTTP binding (`3746387d` + `4ac22fdf`).
#[cfg(feature = "enterprise-auth")]
#[allow(clippy::too_many_arguments)]
pub async fn probe_durable_saml_exchange_and_http_policy_facade_closure(
    cx: &Cx,
    replay: &fastmcp_rust::http_auth::enterprise::replay::IdentityAssertionReplay,
    profile: &fastmcp_rust::http_auth::enterprise::policy::EnterpriseProfile,
    grant: fastmcp_rust::http_auth::enterprise::saml::VerifiedSamlAssertionGrant,
    flow: fastmcp_rust::http_auth::enterprise::replay::IdentityAssertionFlowEvidence,
    driver: &fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeDriver,
    idp_secret: &fastmcp_rust::http_auth::enterprise::response::EnterpriseClientSecret,
    ras_secret: &fastmcp_rust::http_auth::enterprise::response::EnterpriseClientSecret,
    id_jag_keys: &fastmcp_rust::http_auth::enterprise::verification::IdJagVerificationKeys,
    mappings: &fastmcp_rust::http_auth::enterprise::identity::EnterpriseSamlSubjectMappingTable,
    policy: &fastmcp_rust::http_auth::enterprise::http::EnterpriseHttpPolicy,
    now_monotonic: std::time::Instant,
    wall_now: std::time::SystemTime,
) -> Result<
    Option<fastmcp_rust::modern::ClientBuilder>,
    fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeError,
> {
    use fastmcp_rust::http_auth::enterprise::replay::ReservedSamlAssertionGrant;
    use fastmcp_rust::http_auth::enterprise::response::{
        EnterpriseResponseOutcome, EnterpriseSamlBoundAccessToken, ReservedSamlExchangedIdJag,
    };
    use fastmcp_rust::http_auth::enterprise::verification::{
        ResourceTenantExpectation, TenantExpectation,
    };

    let Ok(reserved): Result<ReservedSamlAssertionGrant, _> = replay
        .reserve_saml(cx, profile, grant, flow, wall_now, cx.now())
        .await
    else {
        return Ok(None);
    };
    let (stage1, _) = driver
        .exchange_reserved_saml_grant_for_id_jag(
            cx,
            reserved,
            idp_secret,
            id_jag_keys,
            TenantExpectation::SingleTenant,
            ResourceTenantExpectation::SingleTenant,
            None,
            wall_now,
        )
        .await?;
    let EnterpriseResponseOutcome::Success {
        value: exchanged, ..
    }: EnterpriseResponseOutcome<ReservedSamlExchangedIdJag> = stage1
    else {
        return Ok(None);
    };
    let (stage2, _) = driver
        .exchange_reserved_saml_id_jag_for_access_token(
            cx,
            exchanged,
            mappings,
            mappings.snapshot(),
            ras_secret,
            wall_now,
        )
        .await?;
    let EnterpriseResponseOutcome::Success { value: token, .. }: EnterpriseResponseOutcome<
        EnterpriseSamlBoundAccessToken,
    > = stage2
    else {
        return Ok(None);
    };
    let Ok(credential) = token.into_http_credential(policy, now_monotonic, wall_now) else {
        return Ok(None);
    };
    Ok(Some(
        fastmcp_rust::modern::ClientBuilder::new().http_bearer_credential(credential),
    ))
}

/// External facade-only closure for durable SAML `_with_provider` parity,
/// composed `authorize_http_saml_with_provider`, and the §0.6 SAML
/// refresh-token -> ID-JAG -> HTTP hop (`bd-043ft`): proves
/// `EnterpriseHttpSamlAuthorization`, `authorize_http_saml_with_provider`,
/// `EnterpriseHttpSamlRefreshAuthorization`,
/// `EnterpriseHttpSamlRefreshAuthorizationOutcome`,
/// `authorize_http_saml_refresh_with_provider`,
/// `exchange_reserved_saml_grant_for_id_jag_with_provider`,
/// `exchange_reserved_saml_grant_for_refresh_token_with_provider`,
/// `exchange_saml_refresh_token_for_id_jag_with_provider`,
/// `exchange_reserved_saml_id_jag_for_access_token_with_provider`,
/// `ReservedSamlRefreshTokenCustody`, `ReservedSamlRefreshedIdJag`, and
/// `SamlRefreshTokenRevocationHandle` resolve cleanly through `fastmcp_rust`
/// alone.
#[cfg(feature = "enterprise-auth")]
#[allow(clippy::too_many_arguments)]
pub async fn probe_durable_saml_with_provider_facade_closure(
    cx: &Cx,
    driver: &fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeDriver,
    grant: fastmcp_rust::http_auth::enterprise::saml::VerifiedSamlAssertionGrant,
    flow: fastmcp_rust::http_auth::enterprise::replay::IdentityAssertionFlowEvidence,
    authorization: fastmcp_rust::http_auth::enterprise::response::EnterpriseHttpSamlAuthorization<'_>,
    refresh_authorization: fastmcp_rust::http_auth::enterprise::response::EnterpriseHttpSamlRefreshAuthorization<'_>,
    reserved: fastmcp_rust::http_auth::enterprise::replay::ReservedSamlAssertionGrant,
    reserved_for_refresh: fastmcp_rust::http_auth::enterprise::replay::ReservedSamlAssertionGrant,
    idp_provider: &fastmcp_rust::http_auth::enterprise::credentials::EnterpriseClientCredentialProvider,
    ras_provider: &fastmcp_rust::http_auth::enterprise::credentials::EnterpriseClientCredentialProvider,
    id_jag_keys: &fastmcp_rust::http_auth::enterprise::verification::IdJagVerificationKeys,
    mappings: &fastmcp_rust::http_auth::enterprise::identity::EnterpriseSamlSubjectMappingTable,
    wall_now: std::time::SystemTime,
) -> Result<
    (
        fastmcp_rust::http_auth::enterprise::response::EnterpriseHttpAuthorizationOutcome,
        Option<fastmcp_rust::http_auth::enterprise::response::EnterpriseSamlBoundAccessToken>,
    ),
    fastmcp_rust::http_auth::enterprise::response::EnterpriseExchangeError,
> {
    use fastmcp_rust::http_auth::enterprise::response::{
        EnterpriseHttpSamlRefreshAuthorizationOutcome, EnterpriseResponseOutcome,
        ReservedSamlRefreshTokenCustody, ReservedSamlRefreshedIdJag,
    };
    use fastmcp_rust::http_auth::enterprise::saml::SamlRefreshTokenRevocationHandle;
    use fastmcp_rust::http_auth::enterprise::verification::{
        ResourceTenantExpectation, TenantExpectation,
    };

    let composed = driver
        .authorize_http_saml_with_provider(cx, grant, flow, authorization, wall_now)
        .await?;
    let (refresh_stage, _) = driver
        .exchange_reserved_saml_grant_for_refresh_token_with_provider(
            cx,
            reserved_for_refresh,
            idp_provider,
            mappings.snapshot(),
            TenantExpectation::SingleTenant,
            None,
            std::time::Duration::from_hours(1),
            4,
            wall_now,
        )
        .await?;
    if let EnterpriseResponseOutcome::Success {
        value: refresh_custody,
        ..
    } = refresh_stage
    {
        let _: &ReservedSamlRefreshTokenCustody = &refresh_custody;
        let _handle: SamlRefreshTokenRevocationHandle = refresh_custody.revocation_handle();
        let (refreshed_stage, _) = driver
            .exchange_saml_refresh_token_for_id_jag_with_provider(
                cx,
                refresh_custody,
                idp_provider,
                mappings.snapshot(),
                id_jag_keys,
                TenantExpectation::SingleTenant,
                ResourceTenantExpectation::SingleTenant,
                None,
                std::time::Duration::from_hours(1),
                wall_now,
            )
            .await?;
        if let EnterpriseResponseOutcome::Success {
            value: refreshed, ..
        } = refreshed_stage
        {
            let _: &ReservedSamlRefreshedIdJag = &refreshed;
            let (_refreshed_jag, rotated) = refreshed.into_parts();
            if let Some(rotated_refresh) = rotated {
                let composed_refresh: EnterpriseHttpSamlRefreshAuthorizationOutcome = driver
                    .authorize_http_saml_refresh_with_provider(
                        cx,
                        rotated_refresh,
                        refresh_authorization,
                        wall_now,
                    )
                    .await?;
                let _ = (composed_refresh.stage, composed_refresh.rotated_refresh_token);
            }
        }
    }
    let (stage1, _) = driver
        .exchange_reserved_saml_grant_for_id_jag_with_provider(
            cx,
            reserved,
            idp_provider,
            mappings.snapshot(),
            id_jag_keys,
            TenantExpectation::SingleTenant,
            ResourceTenantExpectation::SingleTenant,
            None,
            wall_now,
        )
        .await?;
    let EnterpriseResponseOutcome::Success { value: id_jag, .. } = stage1 else {
        return Ok((composed, None));
    };
    let (stage2, _) = driver
        .exchange_reserved_saml_id_jag_for_access_token_with_provider(
            cx,
            id_jag,
            mappings,
            mappings.snapshot(),
            ras_provider,
            wall_now,
        )
        .await?;
    let bound = match stage2 {
        EnterpriseResponseOutcome::Success { value, .. } => Some(value),
        _ => None,
    };
    Ok((composed, bound))
}

/// External facade-only closure proving `modern::ClientBuilder` (and
/// `auto::ClientBuilder` / `legacy_2024::ClientBuilder` under `readme-default`)
/// expose private-CA TLS root binding (`http_resource_root_certificate`),
/// `subscription_timeout_policy`, `application_retry_config`,
/// `ModernHttpExecutorError`, and curated `fastmcp_rust::tls::*` types
/// (including `TlsError`, `ClientAuth`, and `RootCertStore`) through
/// `fastmcp_rust` alone without `testing-lab`.
pub fn probe_facade_client_builder_tls_and_timeout_closure(
    resource: fastmcp_rust::CanonicalHttpUrl,
    certificate_pem: &[u8],
    sub_policy: fastmcp_rust::modern::SubscriptionTimeoutPolicy,
) -> Result<
    Result<fastmcp_rust::modern::ClientBuilder, fastmcp_rust::modern::ModernHttpExecutorError>,
    fastmcp_rust::tls::TlsError,
> {
    let certs = fastmcp_rust::tls::Certificate::from_pem(certificate_pem)?;
    let certificate = certs
        .into_iter()
        .next()
        .unwrap_or_else(|| fastmcp_rust::tls::Certificate::from_der(Vec::new()));
    let _: Option<fastmcp_rust::tls::CertificateChain> = None;
    let _: Option<fastmcp_rust::tls::PrivateKey> = None;
    let _: Option<fastmcp_rust::tls::TlsAcceptor> = None;
    let _: Option<fastmcp_rust::tls::TlsAcceptorBuilder> = None;
    let _ = fastmcp_rust::tls::ClientAuth::Required(fastmcp_rust::tls::RootCertStore::empty());
    #[cfg(feature = "enterprise-auth")]
    {
        let _: &str = fastmcp_rust::modern::ENTERPRISE_AUTHORIZATION_EXTENSION_ID;
        let _: &str = fastmcp_rust::server::ENTERPRISE_AUTHORIZATION_EXTENSION_ID;
        let _: Option<fastmcp_rust::modern::EnterpriseAuthProvider> = None;
        let _: Option<fastmcp_rust::modern::EnterpriseResourceConfiguration> = None;
        let _: Option<fastmcp_rust::modern::EnterpriseResourceError> = None;
        let _: Option<fastmcp_rust::modern::EnterpriseResourcePolicy> = None;
        let _: Option<fastmcp_rust::modern::providers::JwtResourceVerifier> = None;
    }
    #[cfg(feature = "readme-default")]
    {
        let _auto = fastmcp_rust::auto::ClientBuilder::new()
            .subscription_timeout_policy(sub_policy)
            .application_retry_config(1, 10)
            .http_resource_root_certificate(resource.clone(), certificate.clone());
        let _legacy =
            fastmcp_rust::legacy_2024::ClientBuilder::new().application_retry_config(1, 10);
    }
    Ok(fastmcp_rust::modern::ClientBuilder::new()
        .subscription_timeout_policy(sub_policy)
        .application_retry_config(1, 10)
        .http_resource_root_certificate(resource, certificate))
}

/// External facade-only closure for `build_http_endpoint`, `into_http_endpoint`,
/// `Server::stats` / `Server::stats_collector`, `Server::terminate_subscription_streams`,
/// and client `set_outbound_trace_context` / `outbound_trace_context` across all
/// compiled era facades.
pub fn probe_facade_http_endpoint_stats_and_trace_closure(
    http_client: &mut fastmcp_rust::modern::HttpClient,
    stdio_client: &mut fastmcp_rust::modern::Client,
    trace_decision: Option<fastmcp_rust::modern::OutboundTraceDecision>,
) -> Result<fastmcp_rust::modern::ServerHttpEndpoint, fastmcp_rust::modern::ServerHttpEndpointError> {
    let _ = http_client.outbound_trace_context();
    let _ = http_client.set_outbound_trace_context(trace_decision.clone());
    let _ = stdio_client.outbound_trace_context();
    let _ = stdio_client.set_outbound_trace_context(trace_decision);

    let server = fastmcp_rust::modern::ServerBuilder::new("probe-ep", "1.0.0").build();
    let _: Option<fastmcp_rust::modern::StatsSnapshot> = server.stats();
    let _: Option<&fastmcp_rust::modern::ServerStats> = server.stats_collector();
    let _: usize = server.terminate_subscription_streams();
    let _: Result<
        fastmcp_rust::modern::ServerHttpEndpoint,
        fastmcp_rust::modern::ServerHttpEndpointError,
    > = server.into_http_endpoint();

    #[cfg(feature = "readme-default")]
    {
        let auto_server = fastmcp_rust::auto::ServerBuilder::new("probe-auto-ep", "1.0.0").build();
        let _: Option<fastmcp_rust::StatsSnapshot> = auto_server.stats();
        let _: Option<&fastmcp_rust::ServerStats> = auto_server.stats_collector();
        let _: usize = auto_server.terminate_subscription_streams();
        let _ = auto_server.into_http_endpoint("http://127.0.0.1");
        let _ = fastmcp_rust::auto::ServerBuilder::new("probe-auto-ep-2", "1.0.0")
            .build_http_endpoint("http://127.0.0.1");

        let legacy_server =
            fastmcp_rust::legacy_2024::ServerBuilder::new("probe-legacy-ep", "1.0.0").build();
        let _: Option<fastmcp_rust::StatsSnapshot> = legacy_server.stats();
        let _: Option<&fastmcp_rust::ServerStats> = legacy_server.stats_collector();
        let _ = legacy_server.into_http_endpoint("http://127.0.0.1");
        let _ = fastmcp_rust::legacy_2024::ServerBuilder::new("probe-legacy-ep-2", "1.0.0")
            .build_http_endpoint("http://127.0.0.1");
    }

    fastmcp_rust::modern::ServerBuilder::new("probe-ep-2", "1.0.0").build_http_endpoint()
}

/// External facade-only closure for `ReviewedToolHeaders`,
/// `ToolHeaderDispatchError`, `GatewayToolHeaders`, `modern::http_headers`,
/// `modern::HttpClient::call_tool_with_parameter_headers` /
/// `call_tool_with_reviewed_headers` / `call_tool_with_reviewed_headers_and_cancellation`,
/// `negotiated_extensions`, and `modern::Client::request_timeout_policy` /
/// `set_request_timeout_policy`.
pub async fn probe_facade_reviewed_tool_headers_and_client_closure(
    cx: &fastmcp_rust::Cx,
    cancellation: &fastmcp_rust::McpRequestCancellation,
    http_client: &mut fastmcp_rust::modern::HttpClient,
    stdio_client: &mut fastmcp_rust::modern::Client,
    resource: fastmcp_rust::CanonicalHttpUrl,
    schema: fastmcp_rust::JsonValue,
    policy: fastmcp_rust::modern::RequestTimeoutPolicy,
) -> Result<fastmcp_rust::modern::FinalCoreResult, fastmcp_rust::modern::HttpClientError> {
    use fastmcp_rust::modern::http_headers::{
        NonSensitiveHeaderExposure, ParameterHeaderBinding, ToolSchemaRevision,
    };
    use fastmcp_rust::modern::{
        GatewayToolHeaders, MAX_TOOL_HEADER_REQUEST_BYTES, ReviewedToolHeaders,
        ToolHeaderDispatchError,
    };

    let _: usize = MAX_TOOL_HEADER_REQUEST_BYTES;
    let _: Option<GatewayToolHeaders> = None;
    let _: Option<ToolHeaderDispatchError> = None;
    let _: Option<NonSensitiveHeaderExposure> = None;
    let _: Option<ToolSchemaRevision> = None;
    let _ = http_client.negotiated_extensions();
    let _ = stdio_client.negotiated_extensions();
    let _: fastmcp_rust::modern::RequestTimeoutPolicy = stdio_client.request_timeout_policy();
    let _ = stdio_client.set_request_timeout_policy(policy);

    let review = |binding: &ParameterHeaderBinding| binding.header_name() == "Mcp-Param-Region";
    let reviewed = ReviewedToolHeaders::new(resource, "lookup", schema, review)
        .expect("closure check only");
    let _ = http_client
        .call_tool_with_parameter_headers(cx, "lookup", fastmcp_rust::json!({}), &reviewed, &review)
        .await;
    let _ = http_client
        .call_tool_with_reviewed_headers(cx, fastmcp_rust::json!({}), &reviewed, &review)
        .await;
    http_client
        .call_tool_with_reviewed_headers_and_cancellation(
            cx,
            cancellation,
            fastmcp_rust::json!({}),
            &reviewed,
            &review,
        )
        .await
}

/// External facade-only closure for native OIDC authorization-code binding
/// (`5cac72e6`): proves `OidcProvider::authorize`,
/// `AuthorizationApprovalRequest::oidc_nonce`, and
/// `AuthorizationApprovalDecision::with_authentication_time` resolve through
/// `fastmcp_rust` alone.
#[cfg(feature = "auth-server")]
pub fn probe_native_oidc_code_flow_facade_closure(
    provider: &fastmcp_rust::server::oidc::OidcProvider,
    request: &fastmcp_rust::server::oauth::AuthorizationRequest,
    approval_request: &fastmcp_rust::server::oauth::AuthorizationApprovalRequest,
    decision: fastmcp_rust::server::oauth::AuthorizationApprovalDecision,
    authenticated_at: i64,
) -> Result<
    (
        (String, String),
        fastmcp_rust::server::oauth::AuthorizationApprovalDecision,
    ),
    fastmcp_rust::server::oauth::OAuthError,
> {
    let nonce = approval_request.oidc_nonce();
    let authorized = provider.authorize(request, nonce)?;
    let dated = decision.with_authentication_time(authenticated_at)?;
    Ok((authorized, dated))
}

/// External facade-only closure for managed OAuth discovery renewal
/// (`2c7cc590`): proves `ManagedHttpClient::server_discovery_with_cancellation`
/// and its return/error types resolve through `fastmcp_rust` alone (including
/// in ModernOnly `--no-default-features`).
pub async fn probe_managed_oauth_discovery_facade_closure(
    client: &mut fastmcp_rust::http_auth::managed::client::ManagedHttpClient,
    cx: &Cx,
    cancellation: &fastmcp_rust::McpRequestCancellation,
) -> Result<
    fastmcp_rust::ServerDiscoverResult,
    fastmcp_rust::http_auth::managed::client::ManagedHttpClientError,
> {
    client
        .server_discovery_with_cancellation(cx, cancellation)
        .await
}

/// POSITIVE (`testing`, `bd-k6uob`) — proves `TestServer::builder()` returns
/// era-pinned facade builders (`modern::ServerBuilder`, and `auto`/`legacy_2024`
/// when `readme-default` is active) and pairs cleanly with `TestClient::new_modern`
/// + `connect_modern` without naming any internal component crate.
#[cfg(feature = "testing")]
pub async fn probe_testing_facade_closure(
    cx: Cx,
) -> fastmcp_rust::McpResult<(
    fastmcp_rust::modern::Server,
    fastmcp_rust::memory::MemoryTransport,
    fastmcp_rust::MemoryClient,
)> {
    use fastmcp_rust::testing::prelude::*;

    let _stopwatch = Stopwatch::new();
    let _trace = TestTrace::builder("probe").build();
    let (builder, client_transport, server_transport): (
        fastmcp_rust::modern::ServerBuilder,
        fastmcp_rust::memory::MemoryTransport,
        fastmcp_rust::memory::MemoryTransport,
    ) = TestServer::builder()
        .with_name("consumer-probe-modern")
        .with_version("1.0.0")
        .with_request_timeout(5)
        .build_modern();
    let server = builder.tool(Echo).build();
    let client = TestClient::new_modern(cx, client_transport)
        .connect_modern()
        .await?;
    Ok((server, server_transport, client))
}

/// POSITIVE (`testing` + `readme-default`, `bd-k6uob`) — proves `build_auto`,
/// `build_legacy`, and default `build` return facade builders without leaking
/// internal server types.
#[cfg(all(feature = "testing", feature = "readme-default"))]
pub fn probe_testing_dual_era_facade_closure() -> (
    fastmcp_rust::auto::ServerBuilder,
    fastmcp_rust::legacy_2024::ServerBuilder,
) {
    use fastmcp_rust::testing::prelude::*;

    let (auto_builder, _c1, _s1): (
        fastmcp_rust::auto::ServerBuilder,
        fastmcp_rust::memory::MemoryTransport,
        fastmcp_rust::memory::MemoryTransport,
    ) = TestServer::builder().with_name("probe-auto").build_auto();
    let (legacy_builder, _c2, _s2): (
        fastmcp_rust::legacy_2024::ServerBuilder,
        fastmcp_rust::memory::MemoryTransport,
        fastmcp_rust::memory::MemoryTransport,
    ) = TestServer::builder().with_name("probe-legacy").build_legacy();
    let (_default_builder, _c3, _s3): (
        fastmcp_rust::auto::ServerBuilder,
        fastmcp_rust::memory::MemoryTransport,
        fastmcp_rust::memory::MemoryTransport,
    ) = TestServer::builder().build();
    (auto_builder, legacy_builder)
}

/// POSITIVE (`testing-lab`, `bd-k6uob`) — proves deterministic lab test
/// surfaces resolve through `fastmcp_rust::testing::lab` alone.
#[cfg(feature = "testing-lab")]
pub fn probe_testing_lab_facade_closure() {
    use fastmcp_rust::testing::lab::{LabConfig, LabRuntime, TestContext};

    let _: Option<LabConfig> = None;
    let _: Option<LabRuntime> = None;
    let _: Option<TestContext> = None;
}

/// POSITIVE (`extension-authoring`, `bd-k6uob`) — proves the `#[extension]`
/// proc macro expands and `ExtensionBuilder` / `ExtensionHandler` / upstream
/// handles resolve using `fastmcp-rust` as the sole dependency.
#[cfg(feature = "extension-authoring")]
#[fastmcp_rust::extension(
    method = "com.example/probe_ping",
    params_schema = "probe-ping-params-v1",
    result_schema = "probe-ping-result-v1"
)]
async fn probe_extension_ping(
    context: fastmcp_rust::extensions::authoring::ExtensionContext<'_, String>,
    request: String,
) -> McpResult<String> {
    context.checkpoint()?;
    Ok(format!("{}:{request}", context.settings()))
}

#[cfg(feature = "extension-authoring")]
pub fn probe_extension_authoring_facade_closure(
) -> fastmcp_rust::McpResult<fastmcp_rust::extensions::authoring::ExtensionRegistration> {
    use fastmcp_rust::extensions::authoring::{
        ExtensionBuilder, ExtensionDescriptor, ExtensionHandler, ExtensionNotification,
        ExtensionNotificationContext, ExtensionNotificationHandler, ExtensionRequestNotification,
    };

    let _: Option<ExtensionDescriptor> = None;
    let _: Option<&dyn ExtensionHandler<String, String, String>> = Some(&ProbeExtensionPingExtension);
    let _: Option<ExtensionNotification> = None;
    let _: Option<ExtensionRequestNotification> = None;
    let _: Option<fn(ExtensionNotificationContext<'_, String>)> = None;
    let _: Option<&dyn ExtensionNotificationHandler<String, String>> = None;

    #[cfg(feature = "proxy")]
    {
        let _: Option<fastmcp_rust::extensions::authoring::ExtensionHttpUpstream> = None;
        let _: Option<fastmcp_rust::extensions::authoring::ExtensionMemoryUpstream> = None;
        #[cfg(unix)]
        let _: Option<fastmcp_rust::extensions::authoring::ExtensionStdioUpstream> = None;
        #[cfg(feature = "websocket")]
        let _: Option<
            fastmcp_rust::extensions::authoring::ExtensionWebSocketUpstream<
                fastmcp_rust::asupersync::net::TcpStream,
            >,
        > = None;
    }

    let builder = ExtensionBuilder::<String, String, String>::new(
        "com.example/probe",
        1,
        "probe-client-settings-v1",
        "probe-server-settings-v1",
        "v1".to_owned(),
        |_client: String, server: String| Ok(server),
    )?;
    ProbeExtensionPingExtension.register(builder)?.build()
}

/// POSITIVE (`oauth-client-credentials`, `bd-fbnoc` + `bd-k6uob`) — proves
/// enabling `oauth-client-credentials` alone (under `--no-default-features`)
/// activates the server OAuth surface AND client `private_key_jwt`
/// assertion surface through `fastmcp-rust` alone.
#[cfg(feature = "oauth-client-credentials")]
pub fn probe_oauth_client_credentials_facade_closure(
    server: Option<&fastmcp_rust::server::oauth::OAuthServer>,
) -> Option<&fastmcp_rust::server::oauth::OAuthServer> {
    #[cfg(not(target_arch = "wasm32"))]
    let _: Option<
        fastmcp_rust::http_auth::discovery::client_credentials::private_key_jwt::PrivateKeyJwtRegistration,
    > = None;
    server
}

/// POSITIVE (`proxy-legacy`, `bd-k6uob`) — proves `proxy-legacy` activates both
/// proxy types and dual-era `auto`/`legacy_2024` facade builders.
#[cfg(feature = "proxy-legacy")]
pub fn probe_proxy_legacy_facade_closure() {
    let _: Option<fastmcp_rust::auto::ServerBuilder> = None;
    let _: Option<fastmcp_rust::legacy_2024::ServerBuilder> = None;
    let _: Option<&dyn fastmcp_rust::ProxyBackend> = None;
}

/// POSITIVE (`proxy-tasks`, `bd-k6uob`) — proves `proxy-tasks` activates both
/// proxy types and official `FinalTaskRuntime` wiring on `modern::ServerBuilder`.
#[cfg(feature = "proxy-tasks")]
pub fn probe_proxy_tasks_facade_closure(
    runtime: fastmcp_rust::FinalTaskRuntime,
) -> Result<fastmcp_rust::modern::ServerBuilder, fastmcp_rust::ServerExtensionConfigurationError> {
    let _: Option<&dyn fastmcp_rust::ProxyBackend> = None;
    fastmcp_rust::modern::ServerBuilder::new("probe-proxy-tasks", "1.0.0").final_tasks(runtime)
}

/// POSITIVE (`proxy`) — proves `ProxyHttpUpstreamConfig` (885b9d86) and its
/// complete configuration/connect signature are name-closed through the facade
/// alone without naming internal component crates.
#[cfg(feature = "proxy")]
pub async fn probe_proxy_http_upstream_config_facade_closure(
    cx: &fastmcp_rust::Cx,
    registry: &mut fastmcp_rust::ProxyUpstreamBindingRegistry,
    plan: fastmcp_rust::ClientProtocolPlan,
    info: fastmcp_rust::ClientInfo,
    caps: fastmcp_rust::ClientCapabilities,
    credential: fastmcp_rust::BoundBearerCredential,
    resource: fastmcp_rust::CanonicalHttpUrl,
    cert: fastmcp_rust::tls::Certificate,
    request_policy: fastmcp_rust::RequestTimeoutPolicy,
    subscription_policy: fastmcp_rust::SubscriptionTimeoutPolicy,
) -> Result<fastmcp_rust::ProxyClient, fastmcp_rust::McpError> {
    let config: fastmcp_rust::ProxyHttpUpstreamConfig =
        fastmcp_rust::ProxyHttpUpstreamConfig::new(plan, info, caps)
            .bearer_credential(credential)
            .resource_root_certificate(resource, cert)
            .map_err(|_: fastmcp_rust::ModernHttpExecutorError| {
                fastmcp_rust::McpError::invalid_params("probe trust error")
            })?
            .request_timeout_policy(request_policy)
            .subscription_timeout_policy(subscription_policy);
    let _: &fastmcp_rust::modern::ProxyHttpUpstreamConfig = &config;
    let _: &fastmcp_rust::server::ProxyHttpUpstreamConfig = &config;
    let _: &fastmcp_rust::prelude::ProxyHttpUpstreamConfig = &config;
    registry
        .connect_http_with_config(cx, "probe-route", "native-https", 1, &config)
        .await
}

/// POSITIVE (`readme-default` / `tasks`) — proves the newly added managed OAuth
/// Task observation and core subscription recovery types are name-closed
/// through the facade alone.
#[cfg(feature = "readme-default")]
pub fn probe_managed_oauth_task_watch_facade_closure() {
    use fastmcp_rust::http_auth::managed::client::{
        ManagedHttpClient, ManagedTaskWatchEvent, ManagedTaskWatchOutcome,
    };
    let _: Option<ManagedHttpClient> = None;
    let _: fn(ManagedHttpClient, fastmcp_rust::LoggingLevel) -> ManagedHttpClient =
        ManagedHttpClient::with_log_level;
    let _: fn(&mut ManagedHttpClient, fastmcp_rust::LoggingLevel) =
        ManagedHttpClient::set_log_level;
    let _: fn(&ManagedHttpClient) -> Option<fastmcp_rust::LoggingLevel> =
        ManagedHttpClient::log_level;
    let _: Option<ManagedTaskWatchOutcome> = None;
    let _: Option<fn(ManagedTaskWatchEvent<'_>)> = None;
}

/// POSITIVE (`apps`) — proves `ManagedMcpAppsOptions` (a6b0c4b8) is name-closed
/// through the facade alone.
#[cfg(feature = "apps")]
pub fn probe_managed_oauth_apps_options_facade_closure() {
    let _: Option<fastmcp_rust::http_auth::managed::client::ManagedMcpAppsOptions> = None;
}

/// POSITIVE (`native-tls-roots`, `bd-k6uob`) — proves `native-tls-roots`
/// compiles cleanly with the facade HTTP/managed OAuth client builders.
#[cfg(feature = "native-tls-roots")]
pub fn probe_native_tls_roots_facade_closure() -> fastmcp_rust::modern::ClientBuilder {
    let _: Option<fastmcp_rust::http_auth::managed::client::ManagedHttpClient> = None;
    fastmcp_rust::modern::ClientBuilder::new()
}

/// POSITIVE (all profiles, including `--no-default-features`) — proves server
/// scope authorization, named-operation scope policy, and SSE revalidation
/// surfaces are name-closed through `fastmcp-rust` alone across root, `server`,
/// `modern`, and `prelude`.
pub fn probe_server_scope_authorization_facade_closure(
    server: fastmcp_rust::modern::Server,
    request_policy: fastmcp_rust::ScopeRequestPolicy,
    operation_policy: fastmcp_rust::OperationScopePolicy,
    security_policy: fastmcp_rust::HttpSecurityPolicy,
    revalidation: fastmcp_rust::SseRevalidationPolicy,
) -> Result<
    (
        fastmcp_rust::modern::Server,
        fastmcp_rust::HttpSecurityPolicy,
    ),
    fastmcp_rust::McpError,
> {
    let _: Option<fastmcp_rust::modern::HttpSecurityError> = None;
    let _: Option<fastmcp_rust::modern::RequiredScopes> = None;
    let _: Option<fastmcp_rust::modern::ScopeImplicationPolicy> = None;
    let _: Option<fastmcp_rust::modern::ScopePolicyAuthProvider> = None;
    let _: Option<fastmcp_rust::modern::ScopePolicyError> = None;
    let _: Option<fastmcp_rust::modern::ScopeRequestPolicyError> = None;
    let _: Option<fastmcp_rust::modern::ScopeRequestRejection> = None;
    let _: Option<fastmcp_rust::modern::OperationScopePolicyError> = None;
    let _: Option<fastmcp_rust::modern::OperationScopeRejection> = None;
    let _: Option<fastmcp_rust::modern::ScopedOperation> = None;
    let _: Option<fastmcp_rust::modern::SseAuthorizationError> = None;
    let _: Option<fastmcp_rust::server::ScopeRequestPolicy> = None;
    let _: Option<fastmcp_rust::server::OperationScopePolicy> = None;
    let _: Option<fastmcp_rust::prelude::ScopeRequestPolicy> = None;
    let _: Option<fastmcp_rust::prelude::OperationScopePolicy> = None;
    let _: Option<fastmcp_rust::prelude::SseRevalidationPolicy> = None;

    let server = server
        .with_scope_authorization(request_policy.clone())?
        .with_operation_scope_authorization(operation_policy)?;
    let security_policy = security_policy
        .with_scope_authorization(request_policy)
        .map_err(|_: fastmcp_rust::HttpSecurityError| {
            fastmcp_rust::McpError::invalid_params("probe scope policy")
        })?
        .with_sse_revalidation(revalidation)
        .map_err(|_: fastmcp_rust::HttpSecurityError| {
            fastmcp_rust::McpError::invalid_params("probe sse revalidation")
        })?;
    Ok((server, security_policy))
}

/// POSITIVE (`readme-default` / `legacy-2024-11-05`) — proves `auto::Server`
/// and `legacy_2024::Server` expose scope and operation authorization through
/// the facade alone.
#[cfg(feature = "readme-default")]
pub fn probe_dual_and_legacy_server_scope_authorization_facade_closure(
    auto_server: fastmcp_rust::auto::Server,
    legacy_server: fastmcp_rust::legacy_2024::Server,
    request_policy: fastmcp_rust::ScopeRequestPolicy,
    operation_policy: fastmcp_rust::OperationScopePolicy,
) -> Result<
    (
        fastmcp_rust::auto::Server,
        fastmcp_rust::legacy_2024::Server,
    ),
    fastmcp_rust::McpError,
> {
    let auto_server = auto_server
        .with_scope_authorization(request_policy.clone())?
        .with_operation_scope_authorization(operation_policy.clone())?;
    let legacy_server = legacy_server
        .with_scope_authorization(request_policy)?
        .with_operation_scope_authorization(operation_policy)?;
    Ok((auto_server, legacy_server))
}

/// POSITIVE (all profiles, including `--no-default-features`) — proves the
/// newly wired `modern::HttpClient` and `modern::Client` catalog, instruction,
/// and subscription-cancellation methods are name-closed through the facade.
pub fn probe_modern_client_catalog_and_subscription_facade_closure(
    http: &mut fastmcp_rust::modern::HttpClient,
    stdio: &mut fastmcp_rust::modern::Client,
    cx: &fastmcp_rust::Cx,
    request_id: &fastmcp_rust::RequestId,
) -> Result<
    (
        Option<String>,
        Option<fastmcp_rust::RequestId>,
        bool,
        fastmcp_rust::modern::CollectedCatalog,
    ),
    fastmcp_rust::McpError,
> {
    let instructions = http.instructions().map(ToOwned::to_owned);
    let _active = http.active_http_subscription_request_id();
    let cancelled = http.cancel_http_subscription(request_id);
    stdio.cancel_live_catalog_subscription(cx)?;
    let _ = stdio.list_all_resources(fastmcp_rust::ListResourcesParams::default())?;
    let _ =
        stdio.list_all_resource_templates(fastmcp_rust::ListResourceTemplatesParams::default())?;
    let _ = stdio.list_all_prompts(fastmcp_rust::ListPromptsParams::default())?;
    let tools = stdio.list_all_tools(fastmcp_rust::ListToolsParams::default())?;
    Ok((
        instructions,
        http.active_http_subscription_request_id().cloned(),
        cancelled,
        tools,
    ))
}

/// POSITIVE (`readme-default` / `tasks`) — proves one-shot Task input
/// resolution and cancellable Task methods are wired on `modern::HttpClient`
/// and `modern::Client` through `fastmcp-rust` alone.
#[cfg(feature = "readme-default")]
pub async fn probe_modern_tasks_input_resolution_facade_closure(
    http: &mut fastmcp_rust::modern::HttpClient,
    stdio: &mut fastmcp_rust::modern::Client,
    cx: &fastmcp_rust::Cx,
    cancellation: &fastmcp_rust::McpRequestCancellation,
    task_id: fastmcp_rust::FinalTaskId,
    task: &fastmcp_rust::FinalTask,
    responses: fastmcp_rust::FinalTaskInputResponses,
) -> Result<fastmcp_rust::FinalUpdateTaskResult, fastmcp_rust::HttpClientError> {
    let _active_task_sub = http.active_final_task_subscription_request_id();
    let _outcome = http
        .call_tool_outcome_with_cancellation(cx, cancellation, "probe", fastmcp_rust::json!({}))
        .await?;
    let _ = stdio.cancel_live_final_task_subscription(cx);
    let _ = stdio.get_task_with_cancellation(cx, cancellation, task_id.clone());
    let _ = stdio.update_task_with_cancellation(cx, cancellation, task, responses);
    let _ = stdio.cancel_task_with_cancellation(cx, cancellation, task_id.clone());
    #[cfg(unix)]
    let _ = stdio
        .resolve_task_inputs(cx, task_id.clone(), 4, 4096)
        .await;
    #[cfg(unix)]
    let _ = stdio
        .resolve_task_inputs_with_cancellation(cx, cancellation, task_id.clone(), 4, 4096)
        .await;
    let _ = http
        .resolve_task_inputs(cx, task_id.clone(), 4, 4096)
        .await?;
    http.resolve_task_inputs_with_cancellation(cx, cancellation, task_id, 4, 4096)
        .await
}

/// POSITIVE (`websocket`) — proves the newly wired `modern::WebSocketClient`
/// catalog collection, MRTR tool retry, owned subscription listener, and
/// (when `tasks` is enabled) Task input resolution are name-closed through
/// `fastmcp-rust` alone.
#[cfg(feature = "websocket")]
pub async fn probe_modern_websocket_facade_closure(
    ws: &mut fastmcp_rust::modern::WebSocketClient<std::io::Cursor<Vec<u8>>>,
    cx: &fastmcp_rust::Cx,
    cancellation: &fastmcp_rust::McpRequestCancellation,
    metadata: fastmcp_rust::modern::FinalRequestMeta,
) -> Result<
    (
        fastmcp_rust::modern::CollectedCatalog,
        fastmcp_rust::modern::WebSocketCatalogSubscriptionOwner,
    ),
    fastmcp_rust::McpError,
> {
    let _ = ws
        .list_all_tools_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListToolsParams::default(),
        )
        .await?;
    let _ = ws
        .list_all_resources(cx, fastmcp_rust::ListResourcesParams::default())
        .await?;
    let _ = ws
        .list_all_resources_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListResourcesParams::default(),
        )
        .await?;
    let _ = ws
        .list_all_resource_templates(cx, fastmcp_rust::ListResourceTemplatesParams::default())
        .await?;
    let _ = ws
        .list_all_resource_templates_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListResourceTemplatesParams::default(),
        )
        .await?;
    let _ = ws
        .list_all_prompts(cx, fastmcp_rust::ListPromptsParams::default())
        .await?;
    let _ = ws
        .list_all_prompts_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListPromptsParams::default(),
        )
        .await?;
    let _ = ws
        .call_tool_with_mrtr_retry(
            cx,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            "probe",
            fastmcp_rust::json!({}),
            |_| Err(fastmcp_rust::McpError::invalid_params("probe")),
        )
        .await?;
    let tools = ws
        .list_all_tools(cx, fastmcp_rust::ListToolsParams::default())
        .await?;
    let owner = ws
        .open_owned_subscriptions_listener(
            cx,
            fastmcp_rust::SubscriptionFilter {
                tools_list_changed: Some(true),
                ..fastmcp_rust::SubscriptionFilter::default()
            },
            metadata,
        )
        .await?;
    Ok((tools, owner))
}

#[cfg(all(feature = "websocket", feature = "readme-default"))]
pub async fn probe_modern_websocket_task_inputs_facade_closure(
    ws: &mut fastmcp_rust::modern::WebSocketClient<std::io::Cursor<Vec<u8>>>,
    cx: &fastmcp_rust::Cx,
    cancellation: &fastmcp_rust::McpRequestCancellation,
    task_id: fastmcp_rust::FinalTaskId,
) -> Result<fastmcp_rust::FinalUpdateTaskResult, fastmcp_rust::McpError> {
    let _: Option<fastmcp_rust::modern::WebSocketTaskSubscriptionOwner> = None;
    let _ = ws.resolve_task_inputs(cx, task_id.clone(), 4, 4096).await?;
    ws.resolve_task_inputs_with_cancellation(cx, cancellation, task_id, 4, 4096)
        .await
}

/// POSITIVE (all profiles, including `--no-default-features`) — proves a
/// downstream consumer depending solely on `fastmcp_rust` can advertise
/// `sampling`, `roots`, and `elicitation` capabilities, author modern reverse
/// handlers with `ReverseRequestFuture` / `ReverseRequestCancellation` /
/// `Elicit*` / `Root` / `Role`, validate form schemas via
/// `admit_final_form_schema`, use `SchemaResourceRegistry`, and compose
/// `RejectingExtensionNegotiationResolver` through `fastmcp_rust::modern` alone.
pub fn probe_modern_reverse_handlers_and_elicitation_facade_closure()
-> Result<fastmcp_rust::modern::ClientBuilder, fastmcp_rust::modern::SchemaAdmissionError> {
    use fastmcp_rust::modern::extensions::RejectingExtensionNegotiationResolver as ModernExtRejector;
    use fastmcp_rust::modern::{
        AdmittedFinalFormSchema, ClientBuilder, ClientCapabilities, ElicitAction,
        ElicitCompleteNotificationParams, ElicitContentValue, ElicitMode, ElicitRequestFormParams,
        ElicitRequestParams, ElicitRequestUrlParams, ElicitRequestedSchema, ElicitResult,
        ElicitationCapability, ElicitationRequiredErrorData, FinalCreateMessageParams,
        FinalCreateMessageResult, FinalEmbeddedRootsListParams, FinalEmbeddedRootsListResult,
        FinalSamplingMessageContent, FormElicitationCapability, ModernElicitationRequestHandler,
        ModernRootsRequestHandler, ModernSamplingRequestHandler,
        RejectingExtensionNegotiationResolver, ResultMeta, ReverseRequestCancellation,
        ReverseRequestFuture, ReverseRequestHandlers, Role, Root, RootsCapability,
        SamplingCapability, SamplingContentBlock, SchemaRegistryError, SchemaRegistryLimits,
        SchemaResourceRegistry, UrlElicitationCapability, admit_final_form_schema,
    };

    let _: Option<FormElicitationCapability> = None;
    let _: Option<UrlElicitationCapability> = None;
    let _: Option<ElicitMode> = None;
    let _: Option<ElicitRequestFormParams> = None;
    let _: Option<ElicitRequestUrlParams> = None;
    let _: Option<ElicitRequestedSchema> = None;
    let _: Option<ElicitCompleteNotificationParams> = None;
    let _: Option<ElicitationRequiredErrorData> = None;
    let _: Option<ModernSamplingRequestHandler> = None;
    let _: Option<ModernRootsRequestHandler> = None;
    let _: Option<ModernElicitationRequestHandler> = None;
    let _: Option<SchemaRegistryError> = None;
    let _: RejectingExtensionNegotiationResolver = ModernExtRejector;
    let _: ResultMeta = ResultMeta::empty();
    let _: Option<fastmcp_rust::client::ReverseRequestHandlers> = None;
    let _: Option<fastmcp_rust::client::SamplingRequestHandler> = None;
    let _: Option<fastmcp_rust::client::RootsRequestHandler> = None;
    let _: Option<fastmcp_rust::prelude::ReverseRequestHandlers> = None;
    let _: Option<fastmcp_rust::prelude::ElicitResult> = None;

    let admitted_form: AdmittedFinalFormSchema = admit_final_form_schema(fastmcp_rust::json!({
        "type": "object",
        "properties": {
            "confirm": { "type": "boolean" }
        },
        "required": ["confirm"]
    }))?;
    let _ = admitted_form.schema();

    let mut registry = SchemaResourceRegistry::new(SchemaRegistryLimits::default());
    let _ = registry.len();
    let _ = registry.insert("schema://probe/v1", fastmcp_rust::json!({"type": "object"}));

    let capabilities = ClientCapabilities {
        sampling: Some(SamplingCapability::default()),
        elicitation: Some(ElicitationCapability::both()),
        roots: Some(RootsCapability { list_changed: false }),
        ..ClientCapabilities::default()
    };

    let handlers = ReverseRequestHandlers::new()
        .with_modern_sampling_create_message(
            |_cx,
             _cancel: ReverseRequestCancellation,
             _params: FinalCreateMessageParams|
             -> ReverseRequestFuture<'_, FinalCreateMessageResult> {
                Box::pin(async move {
                    Ok(FinalCreateMessageResult {
                        content: FinalSamplingMessageContent::Block(SamplingContentBlock::Text {
                            text: "sampled".to_owned(),
                            annotations: None,
                            meta: None,
                            additional: std::collections::BTreeMap::new(),
                        }),
                        model: "probe-model".to_owned(),
                        role: Role::Assistant,
                        stop_reason: None,
                        meta: None,
                    })
                })
            },
        )
        .with_modern_roots_list(
            |_cx,
             _cancel: ReverseRequestCancellation,
             _params: FinalEmbeddedRootsListParams|
             -> ReverseRequestFuture<'_, FinalEmbeddedRootsListResult> {
                Box::pin(async move {
                    Ok(FinalEmbeddedRootsListResult {
                        roots: vec![Root::with_name("file:///workspace", "workspace")],
                    })
                })
            },
        )
        .with_modern_elicitation_create(
            |_cx,
             _cancel: ReverseRequestCancellation,
             params: ElicitRequestParams|
             -> ReverseRequestFuture<'_, ElicitResult> {
                Box::pin(async move {
                    let result = match params {
                        ElicitRequestParams::Form(_) => {
                            let mut content = std::collections::HashMap::new();
                            content.insert("confirm".to_owned(), ElicitContentValue::Bool(true));
                            ElicitResult::accept(content)
                        }
                        ElicitRequestParams::Url(_) => ElicitResult::accept_url(),
                    };
                    debug_assert!(matches!(result.action, ElicitAction::Accept));
                    Ok(result)
                })
            },
        );

    Ok(ClientBuilder::new()
        .capabilities(capabilities)
        .modern_reverse_request_handlers(handlers))
}

/// POSITIVE (`readme-default`) — proves `legacy_2024::ReverseRequestFuture`
/// closes exact-2024 handler signatures and `TasksNegotiationResolver` composes
/// with `RejectingExtensionNegotiationResolver` across root, `auto`, and `modern`.
#[cfg(feature = "readme-default")]
pub fn probe_legacy_reverse_future_and_tasks_resolver_facade_closure()
-> fastmcp_rust::legacy_2024::ClientBuilder {
    use fastmcp_rust::legacy_2024::{
        ClientBuilder, LegacyListRootsParams, LegacyListRootsResult, LegacyReverseRequestHandlers,
        LegacyRootsRequestHandler, LegacySamplingRequestHandler, ReverseRequestCancellation,
        ReverseRequestFuture, Root,
    };

    let _: Option<LegacySamplingRequestHandler> = None;
    let _: Option<LegacyRootsRequestHandler> = None;
    let _modern_tasks_resolver = fastmcp_rust::modern::TasksNegotiationResolver::with_fallback(
        fastmcp_rust::modern::RejectingExtensionNegotiationResolver,
    );
    let _auto_tasks_resolver = fastmcp_rust::auto::TasksNegotiationResolver::with_fallback(
        fastmcp_rust::auto::RejectingExtensionNegotiationResolver,
    );

    let handlers = LegacyReverseRequestHandlers::new().with_roots_list(
        |_cx,
         _cancel: ReverseRequestCancellation,
         _params: LegacyListRootsParams|
         -> ReverseRequestFuture<'_, LegacyListRootsResult> {
            Box::pin(async move {
                Ok(LegacyListRootsResult {
                    roots: vec![Root::new("file:///legacy")],
                })
            })
        },
    );
    ClientBuilder::new().reverse_request_handlers(handlers)
}

/// POSITIVE (`websocket` + `readme-default`) — proves `auto::WebSocketClient`
/// exposes complete catalog traversal, owned subscription listeners, and Tasks
/// lifecycle/input-resolution parity through `fastmcp-rust` alone.
#[cfg(all(feature = "websocket", feature = "readme-default"))]
#[allow(clippy::too_many_arguments)]
pub async fn probe_auto_websocket_facade_closure(
    ws: &mut fastmcp_rust::auto::WebSocketClient<std::io::Cursor<Vec<u8>>>,
    cx: &fastmcp_rust::Cx,
    cancellation: &fastmcp_rust::auto::McpRequestCancellation,
    metadata: fastmcp_rust::auto::FinalRequestMeta,
    task_id: fastmcp_rust::auto::FinalTaskId,
    task: &fastmcp_rust::auto::FinalTask,
    responses: fastmcp_rust::auto::FinalTaskInputResponses,
) -> Result<
    (
        fastmcp_rust::auto::CollectedCatalog,
        fastmcp_rust::auto::WebSocketCatalogSubscriptionOwner,
        fastmcp_rust::auto::WebSocketTaskSubscriptionOwner,
    ),
    fastmcp_rust::McpError,
> {
    let _ = ws
        .list_all_tools_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListToolsParams::default(),
        )
        .await?;
    let _ = ws
        .list_all_resources(cx, fastmcp_rust::ListResourcesParams::default())
        .await?;
    let _ = ws
        .list_all_resources_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListResourcesParams::default(),
        )
        .await?;
    let _ = ws
        .list_all_resource_templates(cx, fastmcp_rust::ListResourceTemplatesParams::default())
        .await?;
    let _ = ws
        .list_all_resource_templates_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListResourceTemplatesParams::default(),
        )
        .await?;
    let _ = ws
        .list_all_prompts(cx, fastmcp_rust::ListPromptsParams::default())
        .await?;
    let _ = ws
        .list_all_prompts_with_cancellation(
            cx,
            cancellation,
            fastmcp_rust::ListPromptsParams::default(),
        )
        .await?;
    let _ = ws.get_task(cx, task_id.clone()).await?;
    let _ = ws.update_task(cx, task, responses).await?;
    let _ = ws.cancel_task(cx, task_id.clone()).await?;
    let _ = ws.resolve_task_inputs(cx, task_id.clone(), 4, 4096).await?;
    let _ = ws
        .resolve_task_inputs_with_cancellation(cx, cancellation, task_id, 4, 4096)
        .await?;
    ws.open_final_task_subscription_listener(cx, fastmcp_rust::auto::SubscriptionFilter::default())
        .await?;
    let _ = ws
        .poll_final_task_subscription_event(cx, cancellation)
        .await?;
    let _ = ws
        .next_final_task_subscription_event(cx, cancellation)
        .await?;
    let task_owner = ws
        .open_owned_final_task_subscription_listener(
            cx,
            fastmcp_rust::auto::SubscriptionFilter::default(),
            metadata.clone(),
        )
        .await?;
    let tools = ws
        .list_all_tools(cx, fastmcp_rust::ListToolsParams::default())
        .await?;
    let catalog_owner = ws
        .open_owned_subscriptions_listener(
            cx,
            fastmcp_rust::auto::SubscriptionFilter {
                tools_list_changed: Some(true),
                ..fastmcp_rust::auto::SubscriptionFilter::default()
            },
            metadata,
        )
        .await?;
    Ok((tools, catalog_owner, task_owner))
}

/// POSITIVE (all profiles, including `--no-default-features`) — proves
/// `modern::ServerBuilder::{log_level, log_level_filter}`,
/// `modern::Server::{logging_config, console_config, has_tools, has_resources,
/// has_prompts, extension_handler_registry, extension_registry_receipt,
/// display_stats}`, and module-local `modern::` signature types are usable
/// through `fastmcp_rust::modern` alone.
pub fn probe_modern_server_logging_and_config_facade_closure()
-> (fastmcp_rust::modern::LoggingConfig, fastmcp_rust::modern::ConsoleConfig) {
    use fastmcp_rust::modern::{
        BoundBearerCredential, BoundStdioServer, FinalSubscriptionPublisher, HttpOperatorHandle,
        HttpServerConfig, JsonRpcRequest, ListPromptsParams, ListResourceTemplatesParams,
        ListResourcesParams, ListToolsParams, MemoryTransport, OAuthHttpRoutes, ServerBuilder,
        SubscriptionListenHandle, Transport, logging,
    };

    let _: Option<(
        BoundBearerCredential,
        BoundStdioServer<std::io::Cursor<Vec<u8>>, Vec<u8>>,
        FinalSubscriptionPublisher,
        HttpOperatorHandle,
        HttpServerConfig,
        JsonRpcRequest,
        ListPromptsParams,
        ListResourceTemplatesParams,
        ListResourcesParams,
        ListToolsParams,
        MemoryTransport,
        OAuthHttpRoutes,
        SubscriptionListenHandle,
    )> = None;
    fn assert_transport_trait<T: Transport>() {}
    assert_transport_trait::<MemoryTransport>();

    let server = ServerBuilder::new("modern-log-probe", "1.0.0")
        .without_stats()
        .log_level(logging::Level::Debug)
        .log_level_filter(logging::LevelFilter::Warn)
        .build();
    let _ = (
        server.has_tools(),
        server.has_resources(),
        server.has_prompts(),
        server.extension_handler_registry(),
        server.extension_registry_receipt(),
    );
    server.display_stats();
    (
        server.logging_config().clone(),
        server.console_config().clone(),
    )
}

/// POSITIVE (`readme-default`) — proves `auto::ServerBuilder`,
/// `legacy_2024::ServerBuilder`, `auto::Server`, `legacy_2024::Server` expose
/// `log_level`, `log_level_filter`, `logging_config`, `console_config`,
/// `info`, `capabilities`, `has_tools`, `has_resources`, `has_prompts`,
/// `display_stats`, extension inspection (on `auto`), module-local signature
/// re-exports, and (on Unix) `auto::ClientBuilder::connect_supervised_stdio_with_cx`
/// through `fastmcp_rust::auto` / `fastmcp_rust::legacy_2024` alone.
#[cfg(feature = "readme-default")]
pub async fn probe_auto_and_legacy_logging_and_supervised_stdio_closure(
    cx: &fastmcp_rust::Cx,
) -> (
    fastmcp_rust::auto::LoggingConfig,
    fastmcp_rust::legacy_2024::LoggingConfig,
) {
    let _: Option<(
        fastmcp_rust::auto::BoundBearerCredential,
        fastmcp_rust::auto::ConsoleConfig,
        fastmcp_rust::auto::ExtensionId,
        fastmcp_rust::auto::ExtensionRegistryReceipt,
        fastmcp_rust::auto::ModernHttpExecutorError,
        fastmcp_rust::auto::ServerStats,
        fastmcp_rust::auto::StatsSnapshot,
        fastmcp_rust::auto::SubscriptionListenHandle,
        fastmcp_rust::legacy_2024::BoundedListPage<()>,
        fastmcp_rust::legacy_2024::ListPageLimits,
        fastmcp_rust::legacy_2024::RateLimitingMiddleware,
        fastmcp_rust::legacy_2024::ResponseCachingMiddleware,
        fastmcp_rust::legacy_2024::ServerHttpEndpoint,
        fastmcp_rust::legacy_2024::StatsSnapshot,
        fastmcp_rust::legacy_2024::TransformedTool,
    )> = None;

    let auto_server = fastmcp_rust::auto::ServerBuilder::new("auto-log-probe", "1.0.0")
        .without_stats()
        .log_level(fastmcp_rust::auto::logging::Level::Info)
        .log_level_filter(fastmcp_rust::auto::logging::LevelFilter::Error)
        .build();
    let _auto_console: &fastmcp_rust::auto::ConsoleConfig = auto_server.console_config();
    let _auto_info: &fastmcp_rust::auto::ServerInfo = auto_server.info();
    let _auto_caps: &fastmcp_rust::auto::ServerCapabilities = auto_server.capabilities();
    let _ = (
        auto_server.has_tools(),
        auto_server.has_resources(),
        auto_server.has_prompts(),
        auto_server.extension_handler_registry(),
        auto_server.extension_registry_receipt(),
    );
    auto_server.display_stats();

    let legacy_server = fastmcp_rust::legacy_2024::ServerBuilder::new("legacy-log-probe", "1.0.0")
        .without_stats()
        .log_level(fastmcp_rust::legacy_2024::logging::Level::Info)
        .log_level_filter(fastmcp_rust::legacy_2024::logging::LevelFilter::Off)
        .build();
    let _legacy_console: &fastmcp_rust::legacy_2024::ConsoleConfig = legacy_server.console_config();
    let _legacy_info: &fastmcp_rust::legacy_2024::ServerInfo = legacy_server.info();
    let _legacy_caps: &fastmcp_rust::legacy_2024::ServerCapabilities = legacy_server.capabilities();
    let _ = (
        legacy_server.has_tools(),
        legacy_server.has_resources(),
        legacy_server.has_prompts(),
    );
    legacy_server.display_stats();

    #[cfg(unix)]
    if let Ok(policy) = fastmcp_rust::auto::StdioRestartPolicy::new(
        2,
        std::time::Duration::from_secs(30),
        std::time::Duration::from_millis(50),
        std::time::Duration::from_secs(1),
    ) {
        let _ = fastmcp_rust::auto::ClientBuilder::new().connect_supervised_stdio_with_cx(
            cx,
            "/nonexistent-probe",
            &[],
            policy,
        );
    }
    let _ = cx;

    (
        auto_server.logging_config().clone(),
        legacy_server.logging_config().clone(),
    )
}

/// POSITIVE (`websocket` + `readme-default` + `proxy` + `apps`) — proves the
/// newly wired `auto::WebSocketClient`, `modern::WebSocketClient`, and
/// `legacy_2024::WebSocketClient` operational/task/Apps/log-level/proxy
/// surfaces resolve through their respective era modules alone.
#[cfg(all(
    feature = "websocket",
    feature = "readme-default",
    feature = "proxy",
    feature = "apps"
))]
#[allow(clippy::too_many_arguments)]
pub async fn probe_auto_websocket_full_parity_facade_closure(
    mut ws: fastmcp_rust::auto::WebSocketClient<std::io::Cursor<Vec<u8>>>,
    modern_ws: &fastmcp_rust::modern::WebSocketClient<std::io::Cursor<Vec<u8>>>,
    legacy_ws: &fastmcp_rust::legacy_2024::WebSocketClient<std::io::Cursor<Vec<u8>>>,
    cx: &fastmcp_rust::auto::Cx,
    cancellation: &fastmcp_rust::auto::McpRequestCancellation,
    task_id: fastmcp_rust::auto::FinalTaskId,
    driver: &mut fastmcp_rust::auto::FinalTaskDriver,
    wait_policy: fastmcp_rust::auto::FinalTaskWaitPolicy,
    responses: fastmcp_rust::auto::FinalTaskInputResponses,
    progress_marker: fastmcp_rust::auto::ProgressMarker,
    apps_transport: fastmcp_rust::auto::McpAppsInMemoryWireHostTransport,
    apps_config: fastmcp_rust::auto::McpAppsWireHostConfiguration,
) -> Result<fastmcp_rust::auto::ProxyClient, fastmcp_rust::auto::McpError> {
    let _: Option<(
        fastmcp_rust::auto::McpAppsWebSocketClientWirePolicy<'_, std::io::Cursor<Vec<u8>>>,
        fastmcp_rust::auto::WebSocketResponse,
        fastmcp_rust::modern::WebSocketResponse,
        fastmcp_rust::modern::ProxyClient,
        fastmcp_rust::legacy_2024::WebSocketResponse,
        fastmcp_rust::legacy_2024::ProxyClient,
    )> = None;
    let _ = (
        ws.is_closed(),
        ws.has_pending_protocol_work(),
        modern_ws.is_closed(),
        modern_ws.has_pending_protocol_work(),
        legacy_ws.is_closed(),
        legacy_ws.has_pending_protocol_work(),
    );
    let _ = ws.set_log_level(fastmcp_rust::auto::LoggingLevel::Info);
    let _ = ws
        .set_legacy_log_level(cx, fastmcp_rust::auto::LogLevel::Warning)
        .await;
    let _ = ws
        .request_final_core_with_cancellation(
            cx,
            cancellation,
            "tools/list",
            fastmcp_rust::json!({}),
        )
        .await?;
    let _ = ws
        .call_tool_outcome(cx, "probe", fastmcp_rust::json!({}))
        .await?;
    let _ = ws
        .call_tool_outcome_with_cancellation(cx, cancellation, "probe", fastmcp_rust::json!({}))
        .await?;
    let _ = ws
        .call_tool_outcome_with_progress_marker(
            cx,
            "probe",
            fastmcp_rust::json!({}),
            progress_marker,
        )
        .await?;
    let mut handle = ws.attach_final_task(cx, cancellation, task_id).await?;
    let _ = ws.poll_final_task(cx, cancellation, &mut handle).await?;
    let _ = ws
        .wait_final_task(cx, cancellation, &mut handle, wait_policy)
        .await?;
    let _ = ws.drive_final_task(cx, cancellation, driver).await?;
    let _ = ws
        .drive_final_task_watching(cx, cancellation, driver)
        .await?;
    {
        let _watch = ws.watch_final_task(cx, cancellation, &mut handle).await?;
    }
    let _ = ws
        .resume_final_task(cx, cancellation, &mut handle, responses)
        .await?;
    let _active: bool = ws.mcp_apps_active();
    let _ = ws.mcp_apps_wire_host(apps_transport, apps_config);
    ws.into_proxy(1)
}

/// NEGATIVE 1 — the EXTERN PRELUDE half. Differs from the positive above in
/// exactly one dimension: a leading `::`. That is the defect verbatim; the
/// prompt and resource expansions emitted
/// `::fastmcp_server::promote_legacy_prompt_messages`, and a leading `::` names
/// an extern crate instead of the `use <facade>::__private::server as
/// fastmcp_server;` alias the same `quote!` blocks use for everything else.
/// This must fail as an unresolved module or unlinked crate. The identical line
/// inside `crates/fastmcp/tests/` COMPILES, which is the whole reason this
/// crate exists.
#[cfg(feature = "planted-negative")]
pub fn negative_leading_colon_names_an_unlinked_crate() {
    let _ = ::fastmcp_server::promote_legacy_prompt_messages(Vec::new());
}

/// NEGATIVE 2 — the LIST-MEMBERSHIP half, which negative 1 does not cover.
/// Negative 1 fails because of the manifest; this one fails because of the
/// facade's re-export list, which is the property bd-jwvfb is actually about.
/// `ServerBuilder` is the right choice because the facade's own comment at
/// `crates/fastmcp/src/lib.rs:179-182` says exposing it here "would provide an
/// unpinned `Server`/`ServerBuilder` construction route around the facade
/// policy surfaces" — so this guards a stated policy, not just a mechanism.
/// Only this negative would turn red if a future edit dropped a name from
/// `__private::server`; negative 1 would stay red regardless.
#[cfg(feature = "planted-negative")]
pub fn negative_withheld_name_is_not_in_the_private_server_list() {
    let _: Option<fastmcp_rust::__private::server::ServerBuilder> = None;
}

/// NEGATIVE (ModernOnly, `--no-default-features`) — verifies that disabling
/// `readme-default` genuinely withholds `auto::ServerBuilder` (`legacy-2024-11-05`)
/// and `FinalTaskAcceptedInputClaim` (`tasks`) from the consumer surface.
#[cfg(all(
    not(feature = "readme-default"),
    not(feature = "proxy-legacy"),
    not(feature = "proxy-tasks"),
    feature = "planted-negative"
))]
pub fn negative_modern_only_withholds_auto_and_tasks() {
    let _: Option<fastmcp_rust::auto::ServerBuilder> = None;
    let _: Option<fastmcp_rust::FinalTaskAcceptedInputClaim> = None;
}

/// NEGATIVE (`apps`) — verifies that `mcp_apps_bridge` types remain withheld
/// from the curated `__private::protocol` list under the `apps` profile.
#[cfg(all(feature = "apps", feature = "planted-negative"))]
pub fn negative_apps_withheld_from_private_protocol_list() {
    let _: Option<fastmcp_rust::__private::protocol::McpAppsJsonRpcRequestId> = None;
}

/// NEGATIVE (`proxy`) — verifies that the sealed witness
/// `PreparedIncrementalHttpListen` remains withheld under the `proxy` profile
/// per `crates/fastmcp/src/lib.rs:1039-1042`.
#[cfg(all(feature = "proxy", feature = "planted-negative"))]
pub fn negative_proxy_withheld_sealed_witness() {
    let _: Option<fastmcp_rust::PreparedIncrementalHttpListen> = None;
}

/// NEGATIVE (`websocket`) — verifies that raw `AsyncWsClientTransport` remains
/// withheld from the policy-pinned `modern` namespace per
/// `crates/fastmcp/src/lib.rs:3080-3082`.
#[cfg(all(feature = "websocket", feature = "planted-negative"))]
pub fn negative_websocket_withheld_from_modern_namespace() {
    let _: Option<fastmcp_rust::modern::AsyncWsClientTransport<()>> = None;
}

/// NEGATIVE (`auth-server`) — verifies that crate-private `OidcHttpRoutes` and
/// forbidden local-signing `jose::EncodingKey` remain withheld under
/// `builtin-auth-server`.
#[cfg(all(feature = "auth-server", feature = "planted-negative"))]
pub fn negative_auth_server_withheld_internal_routes_and_local_signing_key() {
    let _: Option<fastmcp_rust::server::oauth::OidcHttpRoutes> = None;
    let _: Option<fastmcp_rust::jose::EncodingKey> = None;
}

/// NEGATIVE (`enterprise-auth`, `bd-k6uob`) — verifies that internal JOSE
/// signing material and unexported server-side enterprise token issuers remain
/// withheld under `enterprise-auth`.
#[cfg(all(feature = "enterprise-auth", feature = "planted-negative"))]
pub fn negative_enterprise_auth_withholds_unexported_issuer_and_encoding_key() {
    let _: Option<fastmcp_rust::jose::EncodingKey> = None;
    let _: Option<fastmcp_rust::http_auth::enterprise::UnexportedIssuer> = None;
}

/// NEGATIVE (`jwt-provider-reachable`, `bd-k6uob`) — verifies that enabling
/// `jwt-resource-auth` alone does not expose `fastmcp_rust::jose` or any
/// local signing key.
#[cfg(all(feature = "jwt-provider-reachable", feature = "planted-negative"))]
pub fn negative_jwt_provider_withholds_local_signing_key() {
    let _: Option<fastmcp_rust::jose::EncodingKey> = None;
}

/// NEGATIVE (`testing` without `testing-lab`, `bd-k6uob`) — verifies that
/// enabling production-faithful `testing` alone does NOT leak `testing::lab`
/// deterministic runtime internals (`LabRuntime`).
#[cfg(all(
    feature = "testing",
    not(feature = "testing-lab"),
    feature = "planted-negative"
))]
pub fn negative_testing_without_lab_withholds_lab_runtime() {
    let _: Option<fastmcp_rust::testing::lab::LabRuntime> = None;
}

/// NEGATIVE (without `testing`, `bd-k6uob`) — verifies that `fastmcp_rust::testing`
/// is genuinely absent when `testing` is not enabled.
#[cfg(all(not(feature = "testing"), feature = "planted-negative"))]
pub fn negative_without_testing_withholds_testing_module() {
    let _: Option<fastmcp_rust::testing::TestServer> = None;
}

/// NEGATIVE (`extension-authoring`, `bd-k6uob`) — verifies that the sealed
/// extension authoring module never leaks an unpinned server builder.
#[cfg(all(feature = "extension-authoring", feature = "planted-negative"))]
pub fn negative_extension_authoring_withholds_server_builder() {
    let _: Option<fastmcp_rust::extensions::authoring::ServerBuilder> = None;
}

// ---------------------------------------------------------------------------
// 7. The guard that keeps this instrument from being retired by accident.
// ---------------------------------------------------------------------------
//
// Everything above is only evidence while this crate's extern prelude stays
// narrow. The cheapest way to make a closure failure "go away" is to add the
// component crate the macro expansion failed to resolve, which turns this
// crate into another copy of the blind spot it exists to cover. These
// assertions fire during `cargo check`, so that edit cannot land green.
//
// Each check comes with a control, because a scan that silently matches
// nothing reports the same clean zero as a scan over a clean manifest.

const MANIFEST: &str = include_str!("../Cargo.toml");

/// Substring search usable in a const initializer.
const fn manifest_names(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() == 0 || needle.len() > haystack.len() {
        return false;
    }
    let last = haystack.len() - needle.len();
    let mut start = 0;
    while start <= last {
        let mut i = 0;
        let mut matched = true;
        while i < needle.len() {
            if haystack[start + i] != needle[i] {
                matched = false;
                break;
            }
            i += 1;
        }
        if matched {
            return true;
        }
        start += 1;
    }
    false
}

/// A manifest that violates the rule. The scan must find the forbidden name in
/// here, or its zeroes over the real manifest mean nothing. This fixture is
/// the planted negative for the scanner itself, not for the facade.
const PLANTED_VIOLATION: &str = concat!(
    "[dependencies]\n",
    "fastmcp-rust = { path = \"../crates/fastmcp\" }\n",
    "fastmcp-server = \"0.13.0\"\n",
);

const _: () = assert!(
    manifest_names(PLANTED_VIOLATION.as_bytes(), b"fastmcp-server"),
    "control failed: the scan cannot find a forbidden dependency that is present, so its \
     verdict on the real manifest is not a measurement"
);
const _: () = assert!(
    !manifest_names(PLANTED_VIOLATION.as_bytes(), b"[workspace]"),
    "control failed: the scan reports a section that is absent"
);
const _: () = assert!(
    manifest_names(MANIFEST.as_bytes(), b"fastmcp-rust"),
    "control failed: this manifest must name the facade it probes"
);
const _: () = assert!(
    manifest_names(MANIFEST.as_bytes(), b"[workspace]"),
    "this crate must carry its own [workspace] table; absorbed into the root workspace it \
     inherits feature unification from other members and stops binding a green to the \
     feature set on the command line"
);

// The component crates, each of which would widen this crate's extern prelude
// and silently retire the instrument.
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-core"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-protocol"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-transport"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-server"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-client"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-macros"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-derive"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-console"),
    "this probe must depend on the facade alone"
);
const _: () = assert!(
    !manifest_names(MANIFEST.as_bytes(), b"fastmcp-cli"),
    "this probe must depend on the facade alone"
);
