#!/usr/bin/env python3
"""Pure-TLS local loopback terminator for official MCP conformance OAuth fixtures.

WHY THIS EXISTS
The pinned official suite (`@modelcontextprotocol/conformance@0.2.0-alpha.10`)
binds ephemeral per-scenario resource and authorization servers over plaintext
`http://localhost:<port>`. `fastmcp-client` enforces HTTPS across 32 production
enforcement points in 24 files and deliberately provides no cleartext loopback
escape hatch (`crates/fastmcp-client/src/http_auth.rs`: "A local server behind a
TLS terminator is addressed by its public HTTPS URL from the client side.").

SECURITY & HONESTY INVARIANTS
- Non-auth scenarios (`MCP_CONFORMANCE_SCENARIO` not starting with `auth/`)
  bypass this bridge completely via `os.execv` so non-auth checks run unchanged.
- For `auth/*` scenarios, this bridge performs ONLY loopback transport-layer
  TLS termination: each plain `http://localhost:<P>` fixture origin is mapped
  1-to-1 to a local TLS listener `https://127.0.0.1:<tls_P>` presenting an
  ephemeral per-attempt test CA leaf certificate (`IP:127.0.0.1`, `DNS:localhost`).
- It NEVER probes the suite on its own: every upstream request originates from
  `conformance_client` calling the production `fastmcp-client` library.
- It NEVER alters non-localhost URLs (such as `https://evil.example.com`,
  `https://attacker.example.com`, or `https://conformance-test.local/...`),
  NEVER strips trailing slashes (preserving RFC 9207 `auth/iss-normalized`),
  NEVER modifies status codes, JSON fields, `iss` presence, `client_secret`,
  `application_type`, auth methods, or scopes.
- It NEVER logs tokens, authorization codes, verifiers, secrets, or bodies.
"""

import http.client
import http.server
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import threading
import urllib.parse


CIMD_URL = "https://conformance-test.local/client-metadata.json"
CIMD_DOCUMENT = json.dumps(
    {
        "client_id": CIMD_URL,
        "client_name": "fastmcp-rust-conformance-client",
        "application_type": "native",
        "redirect_uris": [
            "http://127.0.0.1/oauth/callback",
            "http://[::1]/oauth/callback",
        ],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    },
    separators=(",", ":"),
)
ALLOWED_SCOPES = [
    "mcp:basic",
    "mcp:read",
    "mcp:write",
    "mcp:admin",
    "mcp:profile",
]
UPSTREAM_ORIGIN_RE = re.compile(r"http://localhost:(\d+)")
UPSTREAM_ORIGIN_ENC_RE = re.compile(r"http%3[Aa]%2[Ff]%2[Ff]localhost%3[Aa](\d+)")
TLS_ORIGIN_RE = re.compile(r"https://127\.0\.0\.1:(\d+)")
TLS_ORIGIN_ENC_RE = re.compile(r"https%3[Aa]%2[Ff]%2[Ff]127\.0\.0\.1%3[Aa](\d+)")
HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)


class TlsLoopbackMapper:
    """Maps ephemeral plain-HTTP localhost ports 1-to-1 to local TLS listeners."""

    def __init__(self, cert_path: Path, key_path: Path):
        self._lock = threading.Lock()
        self._upstream_to_tls: dict[int, int] = {}
        self._tls_to_upstream: dict[int, int] = {}
        self._servers: list[http.server.ThreadingHTTPServer] = []
        self._threads: list[threading.Thread] = []
        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._ssl_ctx.set_alpn_protocols(["http/1.1"])
        self._ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    def tls_port_for(self, upstream_port: int) -> int:
        with self._lock:
            existing = self._upstream_to_tls.get(upstream_port)
            if existing is not None:
                return existing
            mapper = self

            class ProxyHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format, *args):  # noqa: A002
                    # Never log request paths, queries, codes, or tokens.
                    return

                def _forward(self):
                    content_length = int(self.headers.get("Content-Length", "0"))
                    raw_body = self.rfile.read(content_length) if content_length > 0 else b""
                    target_path = mapper.rewrite_client_to_upstream_text(self.path)
                    forward_body = mapper.rewrite_client_to_upstream_bytes(raw_body)
                    forward_headers = {}
                    for name, value in self.headers.items():
                        lower = name.lower()
                        if lower in HOP_BY_HOP or lower == "host":
                            continue
                        forward_headers[name] = mapper.rewrite_client_to_upstream_text(value)
                    forward_headers["Host"] = f"localhost:{upstream_port}"
                    forward_headers["Connection"] = "close"
                    if forward_body or self.command in {"POST", "PUT", "PATCH"}:
                        forward_headers["Content-Length"] = str(len(forward_body))

                    conn = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=15)
                    try:
                        conn.request(
                            self.command,
                            target_path,
                            body=forward_body if forward_body else None,
                            headers=forward_headers,
                        )
                        resp = conn.getresponse()
                        resp_body = resp.read()
                        resp_status = resp.status
                        resp_reason = resp.reason
                        resp_headers = resp.getheaders()
                    except OSError:
                        self.send_response(502, "Bad Gateway")
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return
                    finally:
                        conn.close()

                    out_body = mapper.rewrite_upstream_to_client_bytes(resp_body)
                    self.send_response(resp_status, resp_reason)
                    for name, value in resp_headers:
                        if name.lower() in HOP_BY_HOP:
                            continue
                        rewritten = mapper.rewrite_upstream_to_client_text(value)
                        self.send_header(name, rewritten)
                    self.send_header("Content-Length", str(len(out_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if out_body:
                        self.wfile.write(out_body)

                def do_GET(self):  # noqa: N802
                    self._forward()

                def do_POST(self):  # noqa: N802
                    self._forward()

                def do_DELETE(self):  # noqa: N802
                    self._forward()

                def do_HEAD(self):  # noqa: N802
                    self._forward()

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
            server.daemon_threads = True
            server.socket = self._ssl_ctx.wrap_socket(server.socket, server_side=True)
            tls_port = server.server_address[1]
            self._upstream_to_tls[upstream_port] = tls_port
            self._tls_to_upstream[tls_port] = upstream_port
            self._servers.append(server)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._threads.append(thread)
            return tls_port

    def _replace_upstream(self, match: re.Match[str]) -> str:
        port = int(match.group(1))
        tls_port = self.tls_port_for(port)
        return f"https://127.0.0.1:{tls_port}"

    def _replace_upstream_enc(self, match: re.Match[str]) -> str:
        port = int(match.group(1))
        tls_port = self.tls_port_for(port)
        return f"https%3A%2F%2F127.0.0.1%3A{tls_port}"

    def _replace_tls(self, match: re.Match[str]) -> str:
        tls_port = int(match.group(1))
        with self._lock:
            upstream = self._tls_to_upstream.get(tls_port)
        return f"http://localhost:{upstream}" if upstream is not None else match.group(0)

    def _replace_tls_enc(self, match: re.Match[str]) -> str:
        tls_port = int(match.group(1))
        with self._lock:
            upstream = self._tls_to_upstream.get(tls_port)
        return f"http%3A%2F%2Flocalhost%3A{upstream}" if upstream is not None else match.group(0)

    def rewrite_upstream_to_client_text(self, text: str) -> str:
        text = UPSTREAM_ORIGIN_RE.sub(self._replace_upstream, text)
        return UPSTREAM_ORIGIN_ENC_RE.sub(self._replace_upstream_enc, text)

    def rewrite_upstream_to_client_bytes(self, data: bytes) -> bytes:
        if not data:
            return data
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return data
        rewritten = self.rewrite_upstream_to_client_text(text)
        return rewritten.encode("utf-8") if rewritten != text else data

    def rewrite_client_to_upstream_text(self, text: str) -> str:
        text = TLS_ORIGIN_RE.sub(self._replace_tls, text)
        return TLS_ORIGIN_ENC_RE.sub(self._replace_tls_enc, text)

    def rewrite_client_to_upstream_bytes(self, data: bytes) -> bytes:
        if not data:
            return data
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return data
        rewritten = self.rewrite_client_to_upstream_text(text)
        return rewritten.encode("utf-8") if rewritten != text else data

    def shutdown(self):
        with self._lock:
            servers = list(self._servers)
        for server in servers:
            server.shutdown()
            server.server_close()


def init_ephemeral_tls(tls_dir: Path) -> None:
    """Generate an ephemeral per-attempt EC P-256 test CA and localhost leaf cert."""
    tls_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tls_dir, 0o700)
    ca_key = tls_dir / "ca.key"
    ca_pem = tls_dir / "ca.pem"
    leaf_key = tls_dir / "leaf.key"
    leaf_csr = tls_dir / "leaf.csr"
    leaf_ext = tls_dir / "leaf.ext"
    leaf_pem = tls_dir / "leaf.pem"
    for cmd in (
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)],
        [
            "openssl", "req", "-x509", "-new", "-key", str(ca_key), "-sha256", "-days", "2",
            "-subj", "/CN=FastMCP Conformance Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-out", str(ca_pem),
        ],
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(leaf_key)],
        [
            "openssl", "req", "-new", "-key", str(leaf_key),
            "-subj", "/CN=localhost", "-out", str(leaf_csr),
        ],
    ):
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    leaf_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(leaf_csr),
            "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(leaf_pem), "-days", "2", "-sha256", "-extfile", str(leaf_ext),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for secret in (ca_key, leaf_key):
        os.chmod(secret, 0o600)


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--init-tls":
        init_ephemeral_tls(Path(sys.argv[2]))
        return 0
    if len(sys.argv) < 2:
        sys.stderr.write("usage: conformance_oauth_bridge.py <server-url>\n")
        return 2
    server_url = sys.argv[-1]
    adapter_bin = os.environ.get("FASTMCP_BRIDGE_BIN", "")
    if not adapter_bin:
        sys.stderr.write("conformance_oauth_bridge: FASTMCP_BRIDGE_BIN is unset\n")
        return 2

    scenario = os.environ.get("MCP_CONFORMANCE_SCENARIO", "")
    # Non-auth scenarios run completely unchanged without TLS proxy or OAuth env.
    if not scenario.startswith("auth/"):
        os.execv(adapter_bin, [adapter_bin, server_url])

    tls_dir_raw = os.environ.get("FASTMCP_BRIDGE_TLS_DIR", "")
    profile = os.environ.get("FASTMCP_BRIDGE_PROFILE", "cimd-preregistered")
    if not tls_dir_raw:
        sys.stderr.write("conformance_oauth_bridge: FASTMCP_BRIDGE_TLS_DIR is unset\n")
        return 2
    tls_dir = Path(tls_dir_raw)
    ca_pem = (tls_dir / "ca.pem").read_text(encoding="utf-8")
    cert_path = tls_dir / "leaf.pem"
    key_path = tls_dir / "leaf.key"

    parsed = urllib.parse.urlsplit(server_url)
    if parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1"} or not parsed.port:
        sys.stderr.write("conformance_oauth_bridge: refusing non-loopback HTTP fixture URL\n")
        return 2

    mapper = TlsLoopbackMapper(cert_path, key_path)
    try:
        tls_rs_port = mapper.tls_port_for(parsed.port)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        tls_resource_url = f"https://127.0.0.1:{tls_rs_port}{path}"

        if profile == "cimd-preregistered":
            harness_cfg = {
                "preauthorized_redirect": True,
                "resource": tls_resource_url,
                "registration_mode": "cimd_or_preregistered",
                "preregistered_client_id": "fastmcp-conformance-native-client",
                "client_metadata": {
                    "url": CIMD_URL,
                    "document_json": CIMD_DOCUMENT,
                },
                "allowed_issuer_hosts": ["localhost", "127.0.0.1"],
                "allowed_scopes": ALLOWED_SCOPES,
                "resource_root_pem": ca_pem,
                "issuer_root_pem": ca_pem,
                "authorization_root_pem": ca_pem,
                "timeout_seconds": 20,
            }
        elif profile == "cimd-dcr":
            harness_cfg = {
                "preauthorized_redirect": True,
                "resource": tls_resource_url,
                "registration_mode": "cimd_or_dcr",
                "client_name": "fastmcp-rust-conformance-client",
                "client_metadata": {
                    "url": CIMD_URL,
                    "document_json": CIMD_DOCUMENT,
                },
                "allowed_issuer_hosts": ["localhost", "127.0.0.1"],
                "allowed_scopes": ALLOWED_SCOPES,
                "resource_root_pem": ca_pem,
                "issuer_root_pem": ca_pem,
                "authorization_root_pem": ca_pem,
                "timeout_seconds": 20,
            }
        else:
            sys.stderr.write(f"conformance_oauth_bridge: unknown profile {profile!r}\n")
            return 2

        child_env = dict(os.environ)
        child_env.pop("FASTMCP_CONFORMANCE_OAUTH", None)
        child_env["FASTMCP_CONFORMANCE_OAUTH_HARNESS"] = json.dumps(
            harness_cfg, separators=(",", ":")
        )
        proc = subprocess.run(
            [adapter_bin, tls_resource_url],
            env=child_env,
            check=False,
        )
        return proc.returncode
    finally:
        mapper.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
