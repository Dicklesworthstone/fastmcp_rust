"""Check the pinned MCP suite's occurrence inventory for one private attempt."""

import collections
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time


PIN = "@modelcontextprotocol/conformance@0.2.0-alpha.10"
SPEC = "2026-07-28"
ORIGINAL_CLIENT_SPEC = "2025-11-25"
SUITE_SHA256 = "5e06bcdc0a80da1cafd48d0ef2a7307b44fe39cc3ff2a70a0ebe11f31b2e3e6f"
ORDERED_STATUSES = ("SUCCESS", "FAILURE", "WARNING", "INFO", "SKIPPED")
STATUSES = set(ORDERED_STATUSES)
FAILURE_CATEGORIES = (
    "discovery",
    "interaction",
    "transport",
    "library",
    "inactive_driver",
    "unsupported_revision",
)
STAMP = r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z"

# Pinned server protocol revision inventory for fastmcp-rust.
# Intermediate 2025 revisions are deliberately unsupported and must never be
# aliased or silently treated as supported. Exact 2024-11-05 is supported when
# the default `legacy-2024-11-05` feature is enabled, but the pinned official
# conformance suite rejects `--spec-version 2024-11-05` outright.
SUPPORTED_SERVER_REVISIONS = ("2026-07-28", "2024-11-05")
SUPPORTED_CLIENT_REVISIONS = ("2026-07-28", "2024-11-05")
SUITE_ACCEPTED_SPEC_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")
UNSUPPORTED_SERVER_REVISIONS = {
    "2025-03-26": {
        "suite_server_scenarios": 0,
        "status": "unsupported",
        "rationale": "Intermediate 2025 revision is not implemented by fastmcp-rust; modern HTTP/stdio reject with -32022 and legacy initialize negotiates back to 2024-11-05.",
    },
    "2025-06-18": {
        "suite_server_scenarios": 26,
        "status": "unsupported",
        "rationale": "Intermediate 2025 revision is not implemented by fastmcp-rust; modern HTTP/stdio reject with -32022 and legacy initialize negotiates back to 2024-11-05.",
    },
    "2025-11-25": {
        "suite_server_scenarios": 32,
        "status": "unsupported",
        "rationale": "Intermediate 2025 revision is not implemented by fastmcp-rust; modern HTTP/stdio reject with -32022 and legacy initialize negotiates back to 2024-11-05.",
    },
}
UNSUPPORTED_CLIENT_REVISIONS = {
    "2025-03-26": {
        "suite_client_scenarios": 2,
        "status": "unsupported",
        "rationale": "Intermediate 2025 revision is not implemented by fastmcp-rust; conformance_client runs ProtocolPolicy::ModernOnly (2026-07-28).",
    },
    "2025-06-18": {
        "suite_client_scenarios": 5,
        "status": "unsupported",
        "rationale": "Intermediate 2025 revision is not implemented by fastmcp-rust; conformance_client runs ProtocolPolicy::ModernOnly (2026-07-28).",
    },
    "2025-11-25": {
        "suite_client_scenarios": 18,
        "status": "unsupported",
        "rationale": "Original client suite revision (2025-11-25) uses legacy initialize/notifications rather than 2026-07-28 server/discover; fastmcp-rust does not implement intermediate 2025 revisions.",
    },
}

# Server scenarios present in pinned alpha.10 outside `--spec-version 2026-07-28`.
UNRUN_2025_ONLY_SERVER_SCENARIOS = (
    "elicitation-sep1034-defaults",
    "elicitation-sep1330-enums",
    "logging-set-level",
    "ping",
    "resources-subscribe",
    "resources-unsubscribe",
    "server-initialize",
    "server-sse-polling",
    "tools-call-elicitation",
    "tools-call-sampling",
    "tools-call-with-logging",
)
UNRUN_EXTENSION_SERVER_SCENARIOS = (
    "tasks-capability-negotiation",
    "tasks-dispatch-and-envelope",
    "tasks-lifecycle",
    "tasks-mrtr-composition",
    "tasks-mrtr-input",
    "tasks-request-headers",
    "tasks-request-state-removal",
    "tasks-required-task-error",
    "tasks-status-notifications",
    "tasks-wire-fields",
)

# Client scenarios present in pinned alpha.10 outside `--spec-version 2026-07-28`.
UNRUN_2025_ONLY_CLIENT_SCENARIOS = (
    "auth/2025-03-26-oauth-endpoint-fallback",
    "auth/2025-03-26-oauth-metadata-backcompat",
    "elicitation-sep1034-client-defaults",
    "initialize",
    "sse-retry",
)
UNRUN_EXTENSION_CLIENT_SCENARIOS = (
    "auth/client-credentials-basic",
    "auth/client-credentials-jwt",
    "auth/dpop",
    "auth/dpop-nonce",
    "auth/enterprise-managed-authorization",
    "auth/wif-jwt-bearer",
)

# Exact documented non-success checks for server `--spec-version 2026-07-28 --suite all`.
DOCUMENTED_SERVER_NON_SUCCESSES = {
    ("server-sse-multiple-streams", "server-sse-streams-functional"): {
        "expected_status": "INFO",
        "classification": "expected_informational",
        "rationale": (
            "The suite sends 3 concurrent tools/list POSTs with equal-quality "
            "`Accept: text/event-stream, application/json`. Under MCP 2026-07-28 "
            "and RFC 9110, fastmcp-server selects application/json on equal-quality "
            "ties for unary requests (http_admission/accept.rs); SSE streaming is "
            "optional and the suite explicitly reports INFO."
        ),
    },
    ("input-required-result-ignore-extra-params", "sep-2322-ignore-unexpected-params"): {
        "expected_status": "WARNING",
        "classification": "deliberate_fail_closed_state_requirement",
        "rationale": (
            "In alpha.10 this scenario skips Round 1 and sends unsolicited "
            "inputResponses without requestState. fastmcp-server fails closed with "
            "-32602 (`final MRTR inputResponses require requestState`, router.rs) so "
            "every MRTR retry validates against framework-issued ExpectedInputLedger "
            "state; when requestState IS present, extra unrecognized keys are ignored "
            "and the call completes."
        ),
    },
    ("input-required-result-missing-input-response", "sep-2322-missing-response-rerequests"): {
        "expected_status": "WARNING",
        "classification": "deliberate_fail_closed_state_requirement",
        "rationale": (
            "In alpha.10 this scenario skips Round 1 and sends unsolicited "
            "inputResponses (`wrong_key`) without requestState. fastmcp-server fails "
            "closed with -32602 (`final MRTR inputResponses require requestState`, "
            "router.rs); even on a state-bearing retry, a zero-progress map naming "
            "none of the outstanding inputs is refused (`Invalid MRTR input request "
            "or response map`, bidirectional.rs) to avoid burning a valid continuation, "
            "while partial progress re-requests remaining missing inputs."
        ),
    },
}

# Exact documented non-success checks for client non-auth `--spec-version 2026-07-28`.
DOCUMENTED_CLIENT_NON_AUTH_NON_SUCCESSES = {
    ("http-standard-headers", "sep-2243-client-includes-standard-headers"): {
        "expected_status": "SKIPPED",
        "classification": "legacy_method_skipped_in_2026_07_28",
        "rationale": (
            "The suite marks initialize and notifications/initialized as SKIPPED under "
            "2026-07-28 because modern stateless HTTP uses server/discover rather than "
            "legacy session initialization."
        ),
    },
    ("request-metadata", "sep-2575-client-retry-supported-version"): {
        "expected_status": "WARNING",
        "classification": "version_accepted_on_first_request",
        "rationale": (
            "conformance_client sends Mcp-Protocol-Version: 2026-07-28 directly; "
            "the fixture accepts the first request without forcing a downgrade retry."
        ),
    },
}

SERVER_ADAPTER_SPECIFIC_BEHAVIORS = (
    "Registers 31 synthetic conformance fixture tools, 3 resources/templates, 6 prompts, "
    "and 1 prompt completion handler tailored to @modelcontextprotocol/conformance@0.2.0-alpha.10.",
    "Installs ConformanceTaskSupervisor on the default in-memory FinalTaskRuntime via "
    "ServerBuilder::task_supervisor; a plain ServerBuilder without a supervisor refuses task creation.",
    "Binds plaintext loopback HTTP via Server::bind_http (no AuthProvider, HttpSecurityPolicy, "
    "or TLS) on a current-thread asupersync runtime with 16 blocking threads.",
    "Uses ServerBuilder::new default ProtocolPolicy::Auto (honoring FASTMCP_PROTOCOL_POLICY), "
    "exposing both 2026-07-28 POST /mcp and exact 2024-11-05 GET /sse + POST /messages.",
    "Shares in-memory SessionState, MRTR exchange registry, and task runtime across scenarios "
    "within one adapter process.",
)

CLIENT_ADAPTER_SPECIFIC_BEHAVIORS = (
    "Runs ProtocolPolicy::ModernOnly (2026-07-28 stateless HTTP) with reverse handlers for "
    "roots, sampling, and form/url elicitation; rewrites plain http://localhost to http://127.0.0.1 "
    "on non-auth scenarios so ReviewedToolHeaders::new_for_loopback_http keeps its IP-literal boundary.",
    "Preserves all 32 production HTTPS enforcement points across 24 files in crates/fastmcp-client/src "
    "unchanged; when --oauth-bridge is explicitly opted in, scripts/conformance_oauth_bridge.py "
    "terminates TLS locally for http://localhost:<port> auth/* fixtures using a fresh ephemeral test CA.",
    "Without --oauth-bridge or explicit FASTMCP_CONFORMANCE_OAUTH(_HARNESS), the OAuth driver is "
    "inactive and auth/* is counted as an unrun authorization lane that can never yield eligibility.",
)


def prefixed(prefix, suffixes):
    return [prefix + suffix for suffix in suffixes.split()]


def repeat(mapping):
    out = []
    for key, count in mapping.items():
        out.extend([key] * count)
    return out


# From the scenario definitions in the pinned alpha.10 dist/index.js.
# These are check IDs on the complete adapter paths, never expected outcomes.
# A failure that short-circuits a scenario leaves incomplete measurements.
def server_checks():
    checks = {name: [name] for name in """
        completion-complete tools-list tools-call-simple-text tools-call-image
        tools-call-audio tools-call-embedded-resource tools-call-mixed-content
        tools-call-error tools-call-with-progress resources-list resources-read-text
        resources-read-binary resources-templates-read prompts-list prompts-get-simple
        prompts-get-with-args prompts-get-embedded-resource prompts-get-with-image
    """.split()}
    checks["tools-list"].append("tools-name-format")
    checks["server-stateless"] = prefixed("sep-2575-", """
        request-meta-invalid-missing-meta http-server-meta-invalid-400
        request-meta-invalid-missing-protocol-version http-server-meta-invalid-400
        request-meta-invalid-missing-client-capabilities http-server-meta-invalid-400
        request-meta-client-info-optional server-implements-discover
        server-identifies-in-result-meta server-declares-prompts-in-discover
        discover-capabilities-match-handlers server-unsupported-version-error
        http-server-unsupported-version-400 http-server-header-mismatch-400
        server-rejects-undeclared-capability missing-capability-http-400
        http-server-method-not-found-404-initialize http-server-method-not-found-404-ping
        http-server-method-not-found-404-logging-setlevel
        http-server-method-not-found-404-resources-subscribe
        http-server-method-not-found-404-resources-unsubscribe
        http-server-method-not-found-404 http-server-no-independent-requests-on-stream
        server-no-log-without-loglevel server-sends-subscription-ack
        server-tags-subscription-id server-honors-notification-filter
        server-sends-prompts-list-changed-on-subscription
        server-sends-tools-list-changed-on-subscription http-server-error-jsonrpc-id
    """)
    checks["json-schema-2020-12"] = (
        prefixed("json-schema-2020-12-", "tool-found $schema $defs additionalProperties")
        + prefixed("sep-2106-", "composition-keywords-preserved conditional-keywords-preserved anchor-keyword-preserved")
    )
    checks["server-sse-multiple-streams"] = ["server-accepts-multiple-post-streams", "server-sse-streams-functional"]
    checks["sep-2164-resource-not-found"] = prefixed("sep-2164-", "no-empty-contents error-code data-uri")
    checks["dns-rebinding-protection"] = ["localhost-host-rebinding-rejected", "localhost-host-valid-accepted"]
    checks["caching"] = prefixed("sep-2549-", """
        tools-list-caching-hints prompts-list-caching-hints resources-list-caching-hints
        resources-templates-list-caching-hints resources-read-caching-hints ttl-non-negative cache-scope-valid
    """)
    # Five invalid standard headers each exercise HTTP and JSON-RPC rejection.
    checks["http-header-validation"] = (
        prefixed("sep-2243-server-", "reject-invalid-headers reject-error-code") * 5
        + ["sep-2243-server-accepts-whitespace-header-value"]
        + ["sep-2243-header-name-case-insensitive"] * 2
    )
    checks["http-custom-header-server-validation"] = prefixed("sep-2243-server-", """
        decode-base64 reject-invalid-param-chars reject-param-mismatch
        reject-invalid-param-chars reject-param-mismatch validate-param-match
        validate-param-match validate-param-match reject-param-mismatch
    """)
    for name, stem in {
        "basic-elicitation": "elicitation", "basic-sampling": "sampling",
        "basic-list-roots": "list-roots", "request-state": "request-state",
        "multiple-input-requests": "multiple-inputs", "non-tool-request": "non-tool",
    }.items():
        checks["input-required-result-" + name] = prefixed(f"sep-2322-{stem}-", "incomplete complete")
    for name, suffixes in {
        "multi-round": "multi-round-r1 multi-round-r2 multi-round-r3",
        "missing-input-response": "missing-response-rerequests",
        "result-type": "result-type-included",
        "unsupported-methods": "not-on-unsupported-requests",
        "tampered-state": "reject-tampered-state",
        "capability-check": "respect-client-capabilities",
        "ignore-extra-params": "ignore-unexpected-params",
        "validate-input": "validate-input-responses error-on-protocol-error",
    }.items():
        checks["input-required-result-" + name] = prefixed("sep-2322-", suffixes)
    return checks


def client_non_auth_checks_2026():
    return {
        "tools_call": ["tool-add-numbers"],
        "request-metadata": prefixed("sep-2575-", """
            http-client-sends-version-header client-populates-meta client-sends-client-info
            http-version-header-matches-meta client-declares-roots-capability
            client-declares-sampling-capability client-declares-elicitation-capability
            client-retry-supported-version
        """),
        "sep-2322-client-request-state": prefixed("sep-2322-", """
            client-request-state-echoed client-jsonrpc-id-different client-no-state-omitted
            client-parallel-isolation default-result-type-complete
        """),
        "json-schema-ref-no-deref": ["sep-2106-no-network-ref-deref"],
        # Eight methods (including two legacy skips) and three names.
        "http-standard-headers": ["sep-2243-client-includes-standard-headers"] * 11,
        "http-invalid-tool-headers": (
            ["sep-2243-client-reject-invalid-tool", "sep-2243-x-mcp-header-not-empty"]
            + ["sep-2243-x-mcp-header-primitive-only"] * 3
            + ["sep-2243-x-mcp-header-unique"] * 2
            + ["sep-2243-x-mcp-header-charset"] * 4
        ),
        # The suite calls both supplied tools. Seven unsafe strings, three
        # scalar encodings, four literal mirrors and two forbidden mirrors.
        "http-custom-headers": (
            ["sep-2243-client-supports-custom-headers", "sep-2243-client-omit-null"]
            + ["sep-2243-client-base64-unsafe"] * 7
            + ["sep-2243-client-encode-values"] * 3
            + ["sep-2243-client-mirrors-designated-params"] * 6
        ),
    }


def client_checks_inactive_2026():
    checks = client_non_auth_checks_2026()
    auth = {
        "basic-cimd": "cimd-client-id-used",
        "scope-from-www-authenticate": "scope-from-www-authenticate",
        "scope-from-scopes-supported": "scope-from-scopes-supported",
        "scope-omitted-when-undefined": "scope-omitted-when-undefined",
        "scope-step-up": "scope-step-up-initial scope-step-up-escalation sep-2350-scope-union-on-reauth",
        "scope-retry-limit": "scope-retry-limit",
        "pre-registration": "pre-registration-auth",
        "resource-mismatch": "resource-mismatch-rejected",
        "offline-access-scope": "sep-2207-client-metadata-grant-types sep-2207-offline-access-requested",
        "offline-access-not-supported": "sep-2207-offline-access-not-requested",
        "authorization-server-migration": "sep-2352-reregister-on-as-change sep-2352-no-reuse-on-as-change sep-2352-no-cross-as-credential-reuse",
        "iss-supported": "sep-2468-client-compare-iss-supported",
        "iss-not-advertised": "sep-2468-client-proceed-no-iss",
        "iss-supported-missing": "sep-2468-client-reject-missing-iss",
        "iss-wrong-issuer": "sep-2468-client-compare-iss-supported",
        "iss-unexpected": "sep-2468-client-compare-iss-unadvertised",
        "iss-normalized": "sep-2468-client-no-normalization",
        "metadata-issuer-mismatch": "sep-2468-client-validate-metadata-issuer",
    }
    for variant in ["default", "var1", "var2", "var3"]:
        prm = "prm-pathbased-requested " if variant in {"default", "var1"} else ""
        auth["metadata-" + variant] = prm + "authorization-server-metadata client-registration authorization-request token-request"
    for method in ["basic", "post", "none"]:
        auth["token-endpoint-auth-" + method] = "token-endpoint-auth-method resource-parameter-in-authorization resource-parameter-in-token"
    for name, ids in auth.items():
        checks["auth/" + name] = ["incoming-request", "outgoing-response", *ids.split()]
    return checks


def client_checks_preregistered_2026():
    checks = client_non_auth_checks_2026()
    full_prereg = {
        "incoming-request": 9, "outgoing-response": 9, "prm-pathbased-requested": 3,
        "incoming-auth-request": 5, "authorization-server-metadata": 2, "outgoing-auth-response": 5,
        "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
        "token-request": 1, "pkce-code-verifier-sent": 1, "pkce-verifier-matches-challenge": 1,
        "valid-bearer-token": 5,
    }
    rejected_at_callback = {
        "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 3,
        "incoming-auth-request": 4, "authorization-server-metadata": 2, "outgoing-auth-response": 4,
        "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
    }
    rejected_at_as_meta = {
        "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 3,
        "incoming-auth-request": 4, "authorization-server-metadata": 2, "outgoing-auth-response": 4,
    }
    cimd_full = {
        "incoming-request": 8, "outgoing-response": 8, "prm-pathbased-requested": 2,
        "incoming-auth-request": 3, "authorization-server-metadata": 1, "outgoing-auth-response": 3,
        "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
        "token-request": 1, "pkce-code-verifier-sent": 1, "pkce-verifier-matches-challenge": 1,
        "valid-bearer-token": 5,
    }
    checks["auth/authorization-server-migration"] = repeat({
        "incoming-request": 7, "outgoing-response": 7, "prm-pathbased-requested": 3,
        "incoming-auth-request": 5, "authorization-server-metadata": 2, "outgoing-auth-response": 5,
        "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
        "token-request": 1, "pkce-code-verifier-sent": 1, "pkce-verifier-matches-challenge": 1,
        "valid-bearer-token": 3, "sep-2352-reregister-on-as-change": 1,
        "sep-2352-no-reuse-on-as-change": 1, "sep-2352-no-cross-as-credential-reuse": 1,
    })
    checks["auth/basic-cimd"] = repeat({**cimd_full, "cimd-client-id-used": 1})
    checks["auth/iss-normalized"] = repeat({**rejected_at_callback, "sep-2468-client-no-normalization": 1})
    checks["auth/iss-not-advertised"] = repeat({**rejected_at_as_meta, "sep-2468-client-proceed-no-iss": 1})
    checks["auth/iss-supported"] = repeat({**full_prereg, "sep-2468-client-compare-iss-supported": 1})
    checks["auth/iss-supported-missing"] = repeat({**rejected_at_callback, "sep-2468-client-reject-missing-iss": 1})
    checks["auth/iss-unexpected"] = repeat({**rejected_at_as_meta, "sep-2468-client-compare-iss-unadvertised": 1})
    checks["auth/iss-wrong-issuer"] = repeat({**rejected_at_callback, "sep-2468-client-compare-iss-supported": 1})
    checks["auth/metadata-default"] = repeat({**full_prereg, "client-registration": 1})
    checks["auth/metadata-issuer-mismatch"] = repeat({
        "incoming-request": 3, "outgoing-response": 3, "prm-pathbased-requested": 2,
        "incoming-auth-request": 2, "authorization-server-metadata": 1, "outgoing-auth-response": 2,
        "sep-2468-client-validate-metadata-issuer": 1,
    })
    checks["auth/metadata-var1"] = repeat({
        **full_prereg, "incoming-auth-request": 6, "outgoing-auth-response": 6, "client-registration": 1,
    })
    checks["auth/metadata-var2"] = repeat({
        "incoming-request": 5, "outgoing-response": 5, "prm-pathbased-requested": 2,
        "authorization-server-metadata": 1, "client-registration": 1,
        "authorization-request": 1, "token-request": 1,
    })
    checks["auth/metadata-var3"] = repeat({
        "incoming-request": 8, "outgoing-response": 8, "prm-pathbased-requested": 2,
        "incoming-auth-request": 5, "outgoing-auth-response": 5, "authorization-server-metadata": 1,
        "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
        "token-request": 1, "pkce-code-verifier-sent": 1, "pkce-verifier-matches-challenge": 1,
        "valid-bearer-token": 5, "client-registration": 1,
    })
    checks["auth/offline-access-not-supported"] = repeat({
        **full_prereg, "sep-2207-offline-access-not-requested": 1,
    })
    checks["auth/offline-access-scope"] = repeat({
        **cimd_full, "sep-2207-offline-access-requested": 1, "sep-2207-client-metadata-grant-types": 1,
    })
    checks["auth/pre-registration"] = repeat({**rejected_at_as_meta, "pre-registration-auth": 1})
    checks["auth/resource-mismatch"] = repeat({
        "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 2,
        "resource-mismatch-rejected": 1,
    })
    checks["auth/scope-from-scopes-supported"] = repeat({**full_prereg, "scope-from-scopes-supported": 1})
    checks["auth/scope-from-www-authenticate"] = repeat({**full_prereg, "scope-from-www-authenticate": 1})
    checks["auth/scope-omitted-when-undefined"] = repeat({**full_prereg, "scope-omitted-when-undefined": 1})
    checks["auth/scope-retry-limit"] = repeat({
        "incoming-request": 6, "outgoing-response": 6, "prm-pathbased-requested": 3,
        "incoming-auth-request": 5, "authorization-server-metadata": 2, "outgoing-auth-response": 5,
        "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
        "scope-retry-auth-attempt": 1, "token-request": 1, "pkce-code-verifier-sent": 1,
        "pkce-verifier-matches-challenge": 1, "scope-retry-limit": 1,
    })
    checks["auth/scope-step-up"] = repeat({
        "incoming-request": 12, "outgoing-response": 12, "prm-pathbased-requested": 3,
        "incoming-auth-request": 6, "authorization-server-metadata": 2, "outgoing-auth-response": 6,
        "authorization-request": 2, "pkce-code-challenge-sent": 2, "pkce-s256-method-used": 2,
        "scope-step-up-initial": 1, "token-request": 2, "pkce-code-verifier-sent": 2,
        "pkce-verifier-matches-challenge": 2, "valid-bearer-token": 8,
        "scope-step-up-escalation": 1, "sep-2350-scope-union-on-reauth": 1,
    })
    for method in ("basic", "post"):
        checks[f"auth/token-endpoint-auth-{method}"] = repeat({
            **rejected_at_as_meta,
            "token-endpoint-auth-method": 1,
            "resource-parameter-in-authorization": 1,
            "resource-parameter-in-token": 1,
        })
    checks["auth/token-endpoint-auth-none"] = repeat({
        **full_prereg,
        "token-endpoint-auth-method": 1,
        "resource-parameter-in-authorization": 1,
        "resource-parameter-in-token": 1,
        "resource-parameter-valid-uri": 1,
        "resource-parameter-consistency": 1,
    })
    return checks


def client_checks_dcr_2026():
    checks = client_non_auth_checks_2026()
    dcr_rejected_response = {
        "incoming-request": 3, "outgoing-response": 3, "prm-pathbased-requested": 2,
        "incoming-auth-request": 2, "authorization-server-metadata": 1, "outgoing-auth-response": 2,
        "client-registration": 1, "sep-837-application-type-present": 1,
    }
    as_rejected = {
        "incoming-request": 3, "outgoing-response": 3, "prm-pathbased-requested": 2,
        "incoming-auth-request": 2, "authorization-server-metadata": 1, "outgoing-auth-response": 2,
    }
    cimd_full = {
        "incoming-request": 8, "outgoing-response": 8, "prm-pathbased-requested": 2,
        "incoming-auth-request": 3, "authorization-server-metadata": 1, "outgoing-auth-response": 3,
        "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
        "token-request": 1, "pkce-code-verifier-sent": 1, "pkce-verifier-matches-challenge": 1,
        "valid-bearer-token": 5,
    }
    checks["auth/authorization-server-migration"] = repeat({
        **dcr_rejected_response, "sep-2352-reregister-on-as-change": 1,
        "sep-2352-no-reuse-on-as-change": 1, "sep-2352-no-cross-as-credential-reuse": 1,
    })
    checks["auth/basic-cimd"] = repeat({**cimd_full, "cimd-client-id-used": 1})
    checks["auth/iss-normalized"] = repeat({**dcr_rejected_response, "sep-2468-client-no-normalization": 1})
    checks["auth/iss-not-advertised"] = repeat({**as_rejected, "sep-2468-client-proceed-no-iss": 1})
    checks["auth/iss-supported"] = repeat({**dcr_rejected_response, "sep-2468-client-compare-iss-supported": 1})
    checks["auth/iss-supported-missing"] = repeat({**dcr_rejected_response, "sep-2468-client-reject-missing-iss": 1})
    checks["auth/iss-unexpected"] = repeat({**as_rejected, "sep-2468-client-compare-iss-unadvertised": 1})
    checks["auth/iss-wrong-issuer"] = repeat({**dcr_rejected_response, "sep-2468-client-compare-iss-supported": 1})
    checks["auth/metadata-default"] = repeat({
        **dcr_rejected_response, "authorization-request": 1, "token-request": 1,
    })
    checks["auth/metadata-issuer-mismatch"] = repeat({
        **as_rejected, "sep-2468-client-validate-metadata-issuer": 1,
    })
    checks["auth/metadata-var1"] = repeat({
        **dcr_rejected_response, "incoming-auth-request": 3, "outgoing-auth-response": 3,
        "authorization-request": 1, "token-request": 1,
    })
    checks["auth/metadata-var2"] = repeat({
        "incoming-request": 5, "outgoing-response": 5, "prm-pathbased-requested": 2,
        "authorization-server-metadata": 1, "client-registration": 1,
        "authorization-request": 1, "token-request": 1,
    })
    checks["auth/metadata-var3"] = repeat({
        "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 1,
        "authorization-server-metadata": 1, "client-registration": 1,
        "authorization-request": 1, "token-request": 1,
    })
    checks["auth/offline-access-not-supported"] = repeat({
        **dcr_rejected_response, "sep-2207-offline-access-not-requested": 1,
    })
    checks["auth/offline-access-scope"] = repeat({
        **cimd_full, "sep-2207-offline-access-requested": 1, "sep-2207-client-metadata-grant-types": 1,
    })
    checks["auth/pre-registration"] = repeat({**as_rejected, "pre-registration-auth": 1})
    checks["auth/resource-mismatch"] = repeat({
        "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 2,
        "resource-mismatch-rejected": 1,
    })
    checks["auth/scope-from-scopes-supported"] = repeat({**dcr_rejected_response, "scope-from-scopes-supported": 1})
    checks["auth/scope-from-www-authenticate"] = repeat({**dcr_rejected_response, "scope-from-www-authenticate": 1})
    checks["auth/scope-omitted-when-undefined"] = repeat({**dcr_rejected_response, "scope-omitted-when-undefined": 1})
    checks["auth/scope-retry-limit"] = repeat({**dcr_rejected_response, "scope-retry-limit": 1})
    checks["auth/scope-step-up"] = repeat({
        "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 2,
        "scope-step-up-initial": 1, "scope-step-up-escalation": 1, "sep-2350-scope-union-on-reauth": 1,
    })
    for method in ("basic", "post"):
        checks[f"auth/token-endpoint-auth-{method}"] = repeat({
            **as_rejected,
            "token-endpoint-auth-method": 1,
            "resource-parameter-in-authorization": 1,
            "resource-parameter-in-token": 1,
        })
    checks["auth/token-endpoint-auth-none"] = repeat({
        **dcr_rejected_response,
        "token-endpoint-auth-method": 1,
        "resource-parameter-in-authorization": 1,
        "resource-parameter-in-token": 1,
    })
    return checks


def client_checks_2025(oauth_profile):
    non_auth = {
        "initialize": [],
        "tools_call": ["tool-add-numbers"],
        "elicitation-sep1034-client-defaults": [
            "incoming-request", "outgoing-response",
            "client-elicitation-sep1034-string-default",
            "client-elicitation-sep1034-integer-default",
            "client-elicitation-sep1034-number-default",
            "client-elicitation-sep1034-enum-default",
            "client-elicitation-sep1034-boolean-default",
        ],
        "sse-retry": ["incoming-request", "client-sse-graceful-reconnect"],
    }
    if oauth_profile == "inactive":
        base = client_checks_inactive_2026()
        checks = dict(non_auth)
        for name in sorted(k for k in base if k.startswith("auth/") and k in {
            "auth/basic-cimd", "auth/metadata-default", "auth/metadata-var1", "auth/metadata-var2",
            "auth/metadata-var3", "auth/pre-registration", "auth/scope-from-scopes-supported",
            "auth/scope-from-www-authenticate", "auth/scope-omitted-when-undefined",
            "auth/scope-retry-limit", "auth/scope-step-up", "auth/token-endpoint-auth-basic",
            "auth/token-endpoint-auth-none", "auth/token-endpoint-auth-post",
        }):
            checks[name] = [
                check_id for check_id in base[name] if check_id != "sep-2350-scope-union-on-reauth"
            ]
        return checks
    if oauth_profile == "cimd-preregistered":
        full_2025 = {
            "incoming-request": 5, "outgoing-response": 5, "prm-pathbased-requested": 3,
            "incoming-auth-request": 5, "authorization-server-metadata": 2, "outgoing-auth-response": 5,
            "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
            "token-request": 1, "pkce-code-verifier-sent": 1, "pkce-verifier-matches-challenge": 1,
            "valid-bearer-token": 1,
        }
        rejected_as = {
            "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 3,
            "incoming-auth-request": 4, "authorization-server-metadata": 2, "outgoing-auth-response": 4,
        }
        checks = dict(non_auth)
        checks["auth/basic-cimd"] = repeat({
            "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 2,
            "incoming-auth-request": 3, "authorization-server-metadata": 1, "outgoing-auth-response": 3,
            "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
            "cimd-client-id-used": 1, "token-request": 1, "pkce-code-verifier-sent": 1,
            "pkce-verifier-matches-challenge": 1, "valid-bearer-token": 1,
        })
        checks["auth/metadata-default"] = repeat({**full_2025, "client-registration": 1})
        checks["auth/metadata-var1"] = repeat({
            **full_2025, "incoming-auth-request": 6, "outgoing-auth-response": 6, "client-registration": 1,
        })
        checks["auth/metadata-var2"] = repeat({
            "incoming-request": 5, "outgoing-response": 5, "prm-pathbased-requested": 2,
            "authorization-server-metadata": 1, "client-registration": 1,
            "authorization-request": 1, "token-request": 1,
        })
        checks["auth/metadata-var3"] = repeat({
            "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 2,
            "incoming-auth-request": 5, "outgoing-auth-response": 5, "authorization-server-metadata": 1,
            "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
            "token-request": 1, "pkce-code-verifier-sent": 1, "pkce-verifier-matches-challenge": 1,
            "valid-bearer-token": 1, "client-registration": 1,
        })
        checks["auth/pre-registration"] = repeat({**rejected_as, "pre-registration-auth": 1})
        checks["auth/scope-from-scopes-supported"] = repeat({**full_2025, "scope-from-scopes-supported": 1})
        checks["auth/scope-from-www-authenticate"] = repeat({**full_2025, "scope-from-www-authenticate": 1})
        checks["auth/scope-omitted-when-undefined"] = repeat({**full_2025, "scope-omitted-when-undefined": 1})
        checks["auth/scope-retry-limit"] = repeat({
            "incoming-request": 6, "outgoing-response": 6, "prm-pathbased-requested": 3,
            "incoming-auth-request": 5, "authorization-server-metadata": 2, "outgoing-auth-response": 5,
            "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
            "scope-retry-auth-attempt": 1, "token-request": 1, "pkce-code-verifier-sent": 1,
            "pkce-verifier-matches-challenge": 1, "scope-retry-limit": 1,
        })
        checks["auth/scope-step-up"] = repeat({
            "incoming-request": 4, "outgoing-response": 4, "prm-pathbased-requested": 2,
            "incoming-auth-request": 3, "authorization-server-metadata": 1, "outgoing-auth-response": 3,
            "authorization-request": 1, "pkce-code-challenge-sent": 1, "pkce-s256-method-used": 1,
            "scope-step-up-initial": 1, "token-request": 1, "pkce-code-verifier-sent": 1,
            "pkce-verifier-matches-challenge": 1, "valid-bearer-token": 1,
            "scope-step-up-escalation": 1,
        })
        for method in ("basic", "post"):
            checks[f"auth/token-endpoint-auth-{method}"] = repeat({
                **rejected_as,
                "token-endpoint-auth-method": 1,
                "resource-parameter-in-authorization": 1,
                "resource-parameter-in-token": 1,
            })
        checks["auth/token-endpoint-auth-none"] = repeat({
            **full_2025,
            "token-endpoint-auth-method": 1,
            "resource-parameter-in-authorization": 1,
            "resource-parameter-in-token": 1,
            "resource-parameter-valid-uri": 1,
            "resource-parameter-consistency": 1,
        })
        return checks
    raise ValueError(f"client 2025-11-25 profile {oauth_profile!r} has no pinned occurrence inventory")


def client_checks(spec=SPEC, oauth_profile="inactive"):
    if spec == SPEC:
        if oauth_profile == "inactive":
            return client_checks_inactive_2026()
        if oauth_profile == "cimd-preregistered":
            return client_checks_preregistered_2026()
        if oauth_profile == "cimd-dcr":
            return client_checks_dcr_2026()
        raise ValueError("configured OAuth has no pinned occurrence inventory")
    if spec == ORIGINAL_CLIENT_SPEC:
        return client_checks_2025(oauth_profile)
    raise ValueError(f"client selection has no pinned {spec} inventory")


def inventory(role, suite, scenario, spec=SPEC, oauth_profile="inactive"):
    if role == "server":
        if spec != SPEC:
            raise ValueError(f"server selection has no pinned {spec} inventory")
        all_checks = server_checks()
        pending = {"json-schema-2020-12", "http-header-validation", "http-custom-header-server-validation"}
        draft = {s for s in all_checks if s.startswith("input-required-result-")}
        draft.update(["server-stateless", "sep-2164-resource-not-found", "caching",
                      "http-header-validation", "http-custom-header-server-validation"])
        active = set(all_checks) - draft - pending
        groups = {"core": active, "active": active, "draft": draft, "pending": pending}
    elif role == "client":
        all_checks = client_checks(spec=spec, oauth_profile=oauth_profile)
        auth = {s for s in all_checks if s.startswith(("auth/metadata-var", "auth/token-endpoint-auth-", "auth/scope-"))}
        auth.update(["auth/metadata-default", "auth/basic-cimd", "auth/pre-registration"])
        auth = auth & set(all_checks)
        core = auth | ({"tools_call"} & set(all_checks))
        groups = {"auth": auth, "core": core, "draft": set(all_checks) - core,
                  "metadata": {s for s in auth if s.startswith("auth/metadata-")},
                  "sep-835": {s for s in auth if s.startswith("auth/scope-")}}
    else:
        raise ValueError("unknown role")
    groups["all"] = set(all_checks)
    selected = {scenario} if scenario else groups.get(suite)
    if not selected or not selected.issubset(all_checks):
        raise ValueError(f"{role} selection has no pinned {spec} inventory")
    return {s: all_checks[s] for s in sorted(selected)}


def detect_oauth_profile(role):
    if role != "client":
        return False, "not_applicable", False
    bridge = os.environ.get("FASTMCP_OAUTH_BRIDGE") == "1"
    if bridge:
        profile = os.environ.get("FASTMCP_OAUTH_PROFILE", "cimd-preregistered")
        if profile not in {"cimd-preregistered", "cimd-dcr"}:
            raise ValueError(f"unsupported OAuth bridge profile: {profile}")
        return True, profile, True
    if "FASTMCP_CONFORMANCE_OAUTH" in os.environ or "FASTMCP_CONFORMANCE_OAUTH_HARNESS" in os.environ:
        return True, "explicit-env", False
    return False, "inactive", False


def classify_client_failure(scenario, check_id, spec, oauth_driver_active, oauth_profile):
    if spec != SPEC and not scenario.startswith("auth/"):
        return (
            "unsupported_revision",
            f"Client protocol revision {spec} is unsupported by fastmcp-rust (ProtocolPolicy::ModernOnly targets {SPEC}).",
        )
    if not scenario.startswith("auth/"):
        return ("library", "Unexpected non-authorization client failure.")
    if not oauth_driver_active:
        return (
            "inactive_driver",
            "OAuth driver was inactive (missing explicit configuration and plain-HTTP loopback fixture transport mismatch against 32 production HTTPS enforcement points).",
        )
    if scenario in {"auth/token-endpoint-auth-basic", "auth/token-endpoint-auth-post", "auth/pre-registration"}:
        return (
            "library",
            "fastmcp-client interactive authorization-code flow deliberately supports native public clients (token_endpoint_auth_method=none) only; confidential client_secret_basic/client_secret_post is scoped to M2M client_credentials.",
        )
    if scenario in {"auth/iss-not-advertised", "auth/iss-unexpected"}:
        return (
            "library",
            "fastmcp-client enforces fail-closed RFC 9207 mix-up protection (discovery.rs requires authorization_response_iss_parameter_supported=true and oauth.rs requires exact iss on every callback).",
        )
    if scenario == "auth/metadata-var2":
        return (
            "discovery",
            "Suite root PRM returns origin-only resource (omitting /mcp), rejected by fastmcp-client's strict RFC 9728 exact resource identity check (discovery.rs).",
        )
    if scenario == "auth/authorization-server-migration":
        return (
            "library",
            "fastmcp-client deliberately prohibits silent mid-session issuer switching across authorization servers; under cimd-dcr, AS1 mock /register also injects client_secret and omits echoed native public-client RFC 7591 fields.",
        )
    if scenario in {"auth/metadata-default", "auth/metadata-var1", "auth/metadata-var3"}:
        if oauth_profile == "cimd-preregistered" and check_id == "client-registration":
            return (
                "discovery",
                "Preregistered public-client profile skips DCR POST /register while passing PRM, AS metadata, PKCE S256 /authorize, /token, and valid-bearer-token; cimd-dcr exercises DCR POST /register directly.",
            )
        if scenario == "auth/metadata-var3":
            return (
                "discovery",
                "NativeClientRegistration uses constructed well-known PRM URLs rather than custom challenged resource_metadata paths; cimd-preregistered exercises custom PRM via ChallengedOAuthDiscovery.",
            )
        return (
            "discovery",
            "NativeClientRegistration::admit_response deliberately rejects the suite's mock 201 /register response because it injects client_secret for a public native client and omits echoed application_type, token_endpoint_auth_method, grant_types, and response_types.",
        )
    if oauth_profile == "cimd-dcr":
        return (
            "discovery",
            "NativeClientRegistration::admit_response deliberately rejects the suite's mock 201 /register response injecting client_secret and omitting required native public-client RFC 7591 echo fields.",
        )
    if spec != SPEC and scenario == "auth/scope-step-up" and check_id == "scope-step-up-escalation":
        return (
            "unsupported_revision",
            f"Initial 401 OAuth succeeded, but MCP {spec} server rejects modern server/discover before tools/call can trigger the 403 step-up.",
        )
    return ("interaction", "Authorization interaction or callback check failed.")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(262144), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest(root, role, suite, scenario, adapter, baseline, pin, spec, suite_js):
    if pin != PIN:
        raise ValueError("suite or specification changed without inventory review")
    if role == "server" and spec != SPEC:
        raise ValueError("suite or specification changed without inventory review")
    if role == "client" and spec not in {SPEC, ORIGINAL_CLIENT_SPEC}:
        raise ValueError("suite or specification changed without inventory review")
    if suite_js and sha256(Path(suite_js)) != SUITE_SHA256:
        raise ValueError("installed suite differs from pinned inventory")
    oauth_driver_active, oauth_profile, oauth_bridge = detect_oauth_profile(role)
    # Freeze inventory cleanly; explicit-env without pinned profile fails on auth/* at check time.
    inv_profile = "inactive" if oauth_profile == "explicit-env" else oauth_profile
    repo = Path(__file__).resolve().parent.parent
    bridge_path = Path(__file__).resolve().with_name("conformance_oauth_bridge.py")
    revision = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=False, timeout=5)
    return {
        "attempt": root.name, "role": role, "suite": suite, "scenario": scenario,
        "pin": pin, "spec": spec,
        "expected": inventory(role, suite, scenario, spec=spec, oauth_profile=inv_profile),
        "installed_suite_sha256": SUITE_SHA256 if suite_js else None,
        "oauth_configured": oauth_driver_active,
        "oauth_driver_active": oauth_driver_active,
        "oauth_profile": oauth_profile,
        "oauth_bridge": oauth_bridge,
        "bridge_sha256": sha256(bridge_path) if oauth_bridge and bridge_path.is_file() else None,
        "adapter_sha256": sha256(Path(adapter)), "tally_sha256": sha256(Path(__file__)),
        "baseline_sha256": sha256(Path(baseline)) if baseline else None,
        "revision": revision.stdout.strip() or "unknown",
        "host": [platform.system(), platform.machine()],
        "build_target": os.environ.get("FASTMCP_ADAPTER_TARGET", "unknown"),
        "features": os.environ.get("FASTMCP_ADAPTER_FEATURES", "unknown"),
        "toolchain": os.environ.get("FASTMCP_ADAPTER_TOOLCHAIN", "unknown"),
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("non-finite JSON number")


def utc_ms(timestamp, pattern):
    parsed = datetime.datetime.strptime(timestamp, pattern)
    delta = parsed - datetime.datetime(1970, 1, 1)
    return delta // datetime.timedelta(milliseconds=1)


def parse_records(path, role, scenario, started, finished, allow_empty=False):
    label = f"{role}/{scenario}"
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 16 * 1024 * 1024:
        raise ValueError(f"{label} missing, empty or invalid checks file")
    raw = path.read_bytes()
    try:
        records = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                             parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{label} invalid JSON") from error
    if not isinstance(records, list) or (not records and not allow_empty):
        raise ValueError(f"{label} expected nonempty check array")
    for index, record in enumerate(records, 1):
        if (not isinstance(record, dict)
                or not all(isinstance(record.get(k), str) and record[k].strip()
                           for k in ("id", "name", "description", "status", "timestamp"))
                or not re.fullmatch(r"[A-Za-z0-9_.$-]{1,192}", record["id"])
                or record["status"] not in STATUSES
                or not isinstance(record.get("errorMessage", ""), str)
                or record.get("role", role) != role
                or record.get("scenario", scenario) != scenario):
            raise ValueError(f"{label} malformed check at occurrence {index}")
        try:
            observed = utc_ms(record["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError as error:
            raise ValueError(f"{label} bad timestamp at occurrence {index}") from error
        if not started <= observed <= finished:
            raise ValueError(f"{label} stale or future check at occurrence {index}")
    return records, hashlib.sha256(raw).hexdigest()


def scenario_files(results, role, expected, started, finished):
    # Ya() in the pinned suite prefixes only the server role. Client auth
    # scenarios use a real auth/ subdirectory. Accept no other nesting.
    if results.is_symlink() or not results.is_dir():
        raise ValueError(f"{role} missing results directory")
    directories = []
    for path in sorted(results.iterdir()):
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f"{role} unexpected result entry")
        if path.name == "auth" and role == "client":
            children = sorted(path.iterdir())
            if not children:
                raise ValueError("client empty auth partition")
            directories.extend(children)
        else:
            directories.append(path)
    files = {}
    prefix = "server-" if role == "server" else ""
    for path in directories:
        relative = path.relative_to(results).as_posix()
        match = re.fullmatch(rf"{prefix}((?:auth/)?[A-Za-z0-9_-]+)-({STAMP})", relative)
        if path.is_symlink() or not path.is_dir() or not match:
            raise ValueError(f"{role} invalid or wrong-role scenario directory")
        scenario, stamp = match.groups()
        if scenario not in expected or scenario in files:
            raise ValueError(f"{role}/{scenario} unexpected or duplicate scenario")
        created_ms = utc_ms(stamp, "%Y-%m-%dT%H-%M-%S-%fZ")
        if not started <= created_ms <= finished:
            raise ValueError(f"{role}/{scenario} stale or future attempt")
        for entry in path.iterdir():
            if entry.is_symlink() or not entry.is_file():
                raise ValueError(f"{role}/{scenario} unexpected nested output")
        files[scenario] = path / "checks.json"
    missing = sorted(expected.keys() - files.keys())
    if missing:
        raise ValueError(f"{role} missing scenarios {missing}")
    return files


def protocol_inventory(role):
    base = {
        "official_suite_pin": PIN,
        "official_suite_sha256": SUITE_SHA256,
        "suite_accepted_spec_versions": list(SUITE_ACCEPTED_SPEC_VERSIONS),
        "supported_server_revisions": list(SUPPORTED_SERVER_REVISIONS),
        "unsupported_server_revisions": UNSUPPORTED_SERVER_REVISIONS,
        "unsupported_server_revision_count": len(UNSUPPORTED_SERVER_REVISIONS),
        "supported_client_revisions": list(SUPPORTED_CLIENT_REVISIONS),
        "unsupported_client_revisions": UNSUPPORTED_CLIENT_REVISIONS,
        "unsupported_client_revision_count": len(UNSUPPORTED_CLIENT_REVISIONS),
        "official_suite_supports_2024_11_05": False,
        "legacy_2024_11_05_independent_verification": (
            "cargo test --locked -p fastmcp-rust --test server_protocol_qualification"
        ),
    }
    if role == "server":
        base["adapter_specific_behaviors"] = list(SERVER_ADAPTER_SPECIFIC_BEHAVIORS)
    elif role == "client":
        base["adapter_specific_behaviors"] = list(CLIENT_ADAPTER_SPECIFIC_BEHAVIORS)
        base["client_oauth_qualification_verification"] = (
            "cargo test --locked -p fastmcp-rust --test client_oauth_qualification"
        )
    return base


def tally(results, role, expected, started, *, spec=SPEC, oauth_driver_active=False,
          oauth_profile="inactive"):
    if not expected:
        raise ValueError(f"{role} empty selection")
    counts = collections.Counter()
    groups = collections.defaultdict(collections.Counter)
    taxonomy_counts = collections.Counter()
    observations = []
    non_successes = []
    digests = {}
    finished = time.time_ns() // 1_000_000
    for scenario, path in scenario_files(results, role, expected, started, finished).items():
        allow_empty = (role == "client" and spec == ORIGINAL_CLIENT_SPEC and expected[scenario] == [])
        records, digests[scenario] = parse_records(
            path, role, scenario, started, finished, allow_empty=allow_empty
        )
        required = collections.Counter(expected[scenario])
        observed = collections.Counter(record["id"] for record in records)
        if required != observed:
            raise ValueError(f"{role}/{scenario} missing={dict(required - observed)} "
                             f"extra={dict(observed - required)}")
        occurrences = collections.Counter()
        group = "auth" if scenario.startswith("auth/") else "non-auth"
        for record in records:
            check, status = record["id"], record["status"]
            occurrences[check] += 1
            counts[status] += 1
            groups[group][status] += 1
            entry = {"scenario": scenario, "group": group, "id": check,
                     "occurrence": occurrences[check], "status": status}
            observations.append(entry)
            if status != "SUCCESS":
                doc = None
                if role == "server":
                    doc = DOCUMENTED_SERVER_NON_SUCCESSES.get((scenario, check))
                elif role == "client" and group == "non-auth":
                    doc = DOCUMENTED_CLIENT_NON_AUTH_NON_SUCCESSES.get((scenario, check))
                documented = bool(doc and doc["expected_status"] == status)
                non_success = dict(entry, documented=documented)
                if documented:
                    non_success["classification"] = doc["classification"]
                    non_success["rationale"] = doc["rationale"]
                elif role == "client" and status == "FAILURE":
                    category, rationale = classify_client_failure(
                        scenario, check, spec, oauth_driver_active, oauth_profile
                    )
                    taxonomy_counts[category] += 1
                    non_success["failure_category"] = category
                    non_success["rationale"] = rationale
                non_successes.append(non_success)
    severity_counts = {status: counts.get(status, 0) for status in ORDERED_STATUSES}
    inv_profile = "inactive" if oauth_profile == "explicit-env" else oauth_profile
    full_role_scenarios = sorted(
        inventory(role, "all", "", spec=spec, oauth_profile=inv_profile).keys()
    )
    unrun_role_scenarios = sorted(set(full_role_scenarios) - set(expected.keys()))
    unique_pairs = len({(item["scenario"], item["id"]) for item in observations})
    repeated_occurrences = len(observations) - unique_pairs
    unexplained_non_successes = [
        item for item in non_successes
        if item["status"] in {"FAILURE", "SKIPPED"} or (role == "server" and not item["documented"])
    ]
    complete_role_selection = len(unrun_role_scenarios) == 0
    protocol_revision_supported = (spec == SPEC)

    unrun_summary = {
        "selected_role_total": len(full_role_scenarios),
        "executed_count": len(expected),
        "unrun_role_scenarios": unrun_role_scenarios,
        "unrun_role_count": len(unrun_role_scenarios),
    }

    auth_lane_unrun = False
    vacuous_auth_success_count = 0
    if role == "server":
        unrun_summary["unrun_2025_only_suite_scenarios"] = list(UNRUN_2025_ONLY_SERVER_SCENARIOS)
        unrun_summary["unrun_extension_suite_scenarios"] = list(UNRUN_EXTENSION_SERVER_SCENARIOS)
        unrun_summary["unrun_out_of_spec_count"] = (
            len(UNRUN_2025_ONLY_SERVER_SCENARIOS) + len(UNRUN_EXTENSION_SERVER_SCENARIOS)
        )
    elif role == "client":
        all_auth = sorted(s for s in full_role_scenarios if s.startswith("auth/"))
        selected_auth = sorted(s for s in expected if s.startswith("auth/"))
        auth_lane_unrun = (not oauth_driver_active) or (len(selected_auth) == 0)
        if not oauth_driver_active:
            auth_unrun_scenarios = all_auth
            auth_unrun_check_count = sum(groups["auth"].values())
            vacuous_auth_success_count = groups["auth"].get("SUCCESS", 0)
        else:
            auth_unrun_scenarios = sorted(set(all_auth) - set(selected_auth))
            auth_unrun_check_count = 0
            vacuous_auth_success_count = 0
        unrun_summary.update({
            "auth_driver_active": oauth_driver_active,
            "oauth_profile": oauth_profile,
            "auth_lane_unrun": auth_lane_unrun,
            "auth_unrun_scenarios": auth_unrun_scenarios,
            "auth_unrun_scenario_count": len(auth_unrun_scenarios),
            "auth_unrun_check_count": auth_unrun_check_count,
            "vacuous_auth_success_count": vacuous_auth_success_count,
            "unrun_2025_only_suite_scenarios": list(UNRUN_2025_ONLY_CLIENT_SCENARIOS),
            "unrun_extension_suite_scenarios": list(UNRUN_EXTENSION_CLIENT_SCENARIOS),
            "unrun_out_of_spec_count": (
                len(UNRUN_2025_ONLY_CLIENT_SCENARIOS) + len(UNRUN_EXTENSION_CLIENT_SCENARIOS)
            ),
        })

    role_only_eligible = (
        protocol_revision_supported
        and complete_role_selection
        and (role != "client" or (oauth_driver_active and not auth_lane_unrun))
        and severity_counts["FAILURE"] == 0
        and severity_counts["SKIPPED"] == 0
    )

    if not protocol_revision_supported:
        verdict_status = "unsupported_protocol_revision"
    elif role == "client" and not oauth_driver_active and any(s.startswith("auth/") for s in expected):
        if severity_counts["FAILURE"] == 0:
            verdict_status = "inactive_auth_driver"
        elif groups["non-auth"].get("FAILURE", 0) == 0:
            verdict_status = "failed_inactive_auth_driver"
        else:
            verdict_status = "failed"
    elif severity_counts["FAILURE"] > 0:
        verdict_status = "failed"
    elif not complete_role_selection or (role == "client" and auth_lane_unrun):
        verdict_status = "incomplete_unrun_scenarios"
    elif severity_counts["SKIPPED"] > 0:
        verdict_status = "incomplete_skipped_checks"
    elif severity_counts["WARNING"] == 0 and severity_counts["INFO"] == 0:
        verdict_status = "qualified_clean"
    elif unexplained_non_successes:
        verdict_status = "qualified_with_unexplained_non_successes"
    else:
        verdict_status = "qualified_with_documented_non_successes"

    failure_taxonomy = {cat: taxonomy_counts.get(cat, 0) for cat in FAILURE_CATEGORIES}
    verdict = {
        "role": role,
        "spec": spec,
        "protocol_revision_supported": protocol_revision_supported,
        "status": verdict_status,
        "complete_role_selection": complete_role_selection,
        "eligible_for_role_only": role_only_eligible,
        "independent_of_other_role": True,
        "unexplained_non_success_count": len(unexplained_non_successes),
        "note": (
            f"{role}-mode verdict is strictly independent of the other mode "
            "and does not establish aggregate MCP conformance."
        ),
    }
    if role == "client":
        verdict["oauth_driver_active"] = oauth_driver_active
        verdict["oauth_profile"] = oauth_profile
        verdict["auth_lane_unrun"] = auth_lane_unrun
        verdict["vacuous_auth_success_count"] = vacuous_auth_success_count

    return {
        "checks_sha256": digests,
        "counts": dict(counts),
        "severity_counts": severity_counts,
        "failure_taxonomy": failure_taxonomy,
        "unique_check_pairs": unique_pairs,
        "repeated_check_occurrences": repeated_occurrences,
        "finished_ms": finished,
        "partitions": {group: dict(group_counts) for group, group_counts in groups.items()},
        "observations": observations,
        "non_successes": non_successes,
        "unrun": unrun_summary,
        "protocol_inventory": protocol_inventory(role),
        "verdict": verdict,
    }


def write_new(path, data):
    with path.open("x", encoding="utf-8") as output:
        json.dump(data, output, sort_keys=True, indent=2)
        output.write("\n")


def main():
    action, directory, *args = sys.argv[1:]
    root = Path(directory)
    plan = manifest(root, *args)
    path = root / "selection.json"
    if action == "prepare":
        write_new(path, dict(plan, started_ms=time.time_ns() // 1_000_000))
        print(sha256(path))
        return
    if action != "check":
        raise ValueError("unknown action")
    try:
        raw = path.read_bytes()
        selected = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        started = selected.pop("started_ms")
    except (ValueError, AttributeError, KeyError) as error:
        raise ValueError("unreadable selection") from error
    if (type(started) is not int or started <= 0 or selected != plan
            or hashlib.sha256(raw).hexdigest() != os.environ.get("FASTMCP_SELECTION_SHA256")):
        raise ValueError("selection or adapter changed during the attempt")
    role = plan["role"]
    expected = plan["expected"]
    if plan["oauth_profile"] == "explicit-env" and any(s.startswith("auth/") for s in expected):
        raise ValueError("configured OAuth has no pinned occurrence inventory")
    result = tally(
        root / "results",
        role,
        expected,
        started,
        spec=plan["spec"],
        oauth_driver_active=plan["oauth_driver_active"],
        oauth_profile=plan["oauth_profile"],
    )
    write_new(root / "tally.json", dict(plan, started_ms=started, **result))
    severity_counts = result["severity_counts"]
    print(f"{role} scenarios={len(expected)}/{result['unrun']['selected_role_total']} "
          f"checks={len(result['observations'])} "
          f"unique_pairs={result['unique_check_pairs']} "
          f"repeated={result['repeated_check_occurrences']} "
          + " ".join(f"{k}={severity_counts[k]}" for k in ORDERED_STATUSES))
    for group, counts in sorted(result["partitions"].items()):
        print(f"{group} checks={sum(counts.values())} " +
              " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if role == "client":
        tax = result["failure_taxonomy"]
        print("client_failure_taxonomy " + " ".join(f"{k}={tax[k]}" for k in FAILURE_CATEGORIES))
        print(
            f"client_auth_lane active={str(plan['oauth_driver_active']).lower()} "
            f"profile={plan['oauth_profile']} "
            f"auth_lane_unrun={str(result['unrun']['auth_lane_unrun']).lower()} "
            f"auth_unrun_scenarios={result['unrun']['auth_unrun_scenario_count']} "
            f"vacuous_auth_successes={result['unrun']['vacuous_auth_success_count']}"
        )
    for item in result["non_successes"]:
        suffix = ""
        if item.get("documented"):
            suffix = f" classification={item['classification']}"
        elif item.get("failure_category"):
            suffix = f" category={item['failure_category']}"
        print("{status} {scenario}:{id} occurrence={occurrence}{suffix}".format(
            suffix=suffix, **item))
    unsupported_count = (
        result["protocol_inventory"]["unsupported_client_revision_count"]
        if role == "client"
        else result["protocol_inventory"]["unsupported_server_revision_count"]
    )
    print(f"{role} verdict={result['verdict']['status']} "
          f"role_only_eligible={str(result['verdict']['eligible_for_role_only']).lower()} "
          f"unrun_scenarios={result['unrun']['unrun_role_count']} "
          f"unsupported_revisions={unsupported_count}")
    if severity_counts["FAILURE"]:
        print(f"Review failures for the {role} role before changing any baseline.")
        if not plan["baseline_sha256"]:
            # A valid measurement containing failed checks is distinct from
            # a parser error. The wrapper records each result separately.
            sys.exit(3)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError, OverflowError, subprocess.TimeoutExpired) as error:
        detail = str(error) if isinstance(error, ValueError) else type(error).__name__
        sys.exit(f"unverified conformance attempt: {detail}")
