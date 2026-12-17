//! Same-connection human-input continuations through the actual CLI binary.
//! Python supplies an independent peer and a real controlling pseudo-terminal;
//! no SDK test responder can bypass the CLI's review and admission path.

#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

const HARNESS: &str = r#"
import base64
import errno
import fcntl
import hashlib
import http.server
import json
import os
import pathlib
import pty
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time

STATE = "opaque-state-canary-\\-snowman-\u2603"
PROMPT = b"inputResponses> "

def answer(action="accept"):
    form = {"action": action}
    if action == "accept":
        form["content"] = {"label": "reviewed"}
    return {"form": form, "roots": {"roots": []},
            "sample": {"role": "assistant", "model": "operator-supplied",
                       "content": {"type": "text", "text": "reviewed sample"}}}

class Peer:
    def __init__(self, mode, method, log):
        self.mode, self.method, self.log = mode, method, pathlib.Path(log)
        self.calls = []
        self.semantic = None
        self.capabilities = None
        self.task_get_id = None
        self.drive_ids = set()
        self.drive_updates = 0
        self.drive_repeated = False
        self.drive_snapshot = None
        self.drive_last_snapshot_at = None

    def respond(self, request):
        try:
            return self.checked_response(request)
        except BaseException as error:
            with self.log.with_suffix(".errors").open("a", encoding="utf-8") as errors:
                errors.write(type(error).__name__ + ": " + str(error)[:1000] + "\n")
            raise

    def checked_response(self, request):
        with self.log.open("a", encoding="utf-8") as log:
            log.write(json.dumps({"pid": os.getpid(), "pgid": os.getpgrp(), "request": request}) + "\n")
        if "id" not in request:
            return None
        if request["method"] == "server/discover":
            capabilities = {"tools": {}, "resources": {}, "prompts": {}}
            if self.method == "tasks/update" or self.mode.startswith("drive_"):
                capabilities["extensions"] = {"io.modelcontextprotocol/tasks": {}}
            return {"resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": capabilities,
                    "ttlMs": 0, "cacheScope": "private",
                    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "terminal-review-peer", "version": "1"}}}
        if self.method == "tasks/update":
            return self.task_response(request)
        if self.mode.startswith("drive_"):
            return self.drive_response(request)
        assert request["method"] == self.method, request
        params = request["params"]
        semantic = {key: value for key, value in params.items()
                    if key not in ("_meta", "inputResponses", "requestState")}
        capabilities = params["_meta"]["io.modelcontextprotocol/clientCapabilities"]
        assert "sampling" in capabilities and "roots" in capabilities
        assert "form" in capabilities["elicitation"] and "url" not in capabilities["elicitation"]
        assert params["_meta"]["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"
        assert all(previous["id"] != request["id"] for previous in self.calls)
        if self.semantic is None:
            self.semantic, self.capabilities = semantic, capabilities
            assert "inputResponses" not in params and "requestState" not in params
        else:
            assert semantic == self.semantic, (semantic, self.semantic)
            assert capabilities == self.capabilities
            assert params["requestState"] == STATE + str(len(self.calls))
            if self.mode == "state_only" and len(self.calls) == 1:
                assert "inputResponses" not in params
            else:
                expected = answer("decline" if self.mode == "decline" else "accept")
                assert params["inputResponses"] == expected, params
        self.calls.append(request)
        rounds = 2 if self.mode in ("queued", "deadline", "state_only") else 1
        if len(self.calls) <= rounds:
            result = {"resultType": "input_required", "requestState": STATE + str(len(self.calls)),
                      "ttlMs": -1, "cacheScope": "private"}
            if self.mode == "state_only" and len(self.calls) == 1:
                return result
            message = "Review this label; inert URL https://untrusted.example/ and bidi \u202e."
            if self.mode == "oversized":
                message = "x" * (70 * 1024)
            schema = {"type": "object", "properties": {"label": {"type": "string", "minLength": 2}},
                      "required": ["label"]}
            if self.mode == "secret_form":
                schema["description"] = "Enter your private key"
            result["inputRequests"] = {
                "form": {"method": "elicitation/create", "params": {"message": message, "requestedSchema": schema}},
                "roots": {"method": "roots/list"},
                "sample": {"method": "sampling/createMessage", "params": {
                    "messages": [{"role": "user", "content": {"type": "text", "text": "Supply a reviewed reply"}}],
                    "maxTokens": 16}}}
            return result
        result = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}
        if self.method == "tools/call":
            result.update(content=[{"type": "text", "text": "review completed"}], isError=False)
        elif self.method == "resources/read":
            result["contents"] = [{"uri": "test://review", "mimeType": "text/plain", "text": "review completed"}]
        else:
            result["messages"] = [{"role": "assistant", "content": {"type": "text", "text": "review completed"}}]
        return result

    def drive_response(self, request):
        from datetime import datetime, timezone
        params = request["params"]
        assert request["id"] not in self.drive_ids, "a wire request ID was reused"
        self.drive_ids.add(request["id"])
        assert params["_meta"]["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"
        capabilities = params["_meta"]["io.modelcontextprotocol/clientCapabilities"]
        assert capabilities["extensions"]["io.modelcontextprotocol/tasks"] == {}
        assert "roots" in capabilities
        if self.mode == "drive_unselected":
            assert "sampling" not in capabilities and "elicitation" not in capabilities
        else:
            assert "sampling" in capabilities
            assert "form" in capabilities["elicitation"] and "url" not in capabilities["elicitation"]
        if request["method"] == "tools/call":
            assert self.drive_snapshot is None, "accepted Task creation was repeated"
            assert params["name"] == "review" and params["arguments"] == {"message": "unchanged"}
            self.calls.append(request)
            if len(self.calls) == 1:
                assert "requestState" not in params and "inputResponses" not in params
                return {"resultType": "input_required", "requestState": STATE + "initial",
                        "ttlMs": -1, "cacheScope": "private",
                        "inputRequests": {"initial": {"method": "roots/list"}}}
            assert len(self.calls) == 2, "initial MRTR repeated more than its one admitted continuation"
            assert params["requestState"] == STATE + "initial"
            assert params["inputResponses"] == {"initial": {"roots": []}}
            if self.mode == "drive_core_complete":
                return {"resultType": "complete", "content": [{"type": "text", "text": "review completed"}],
                        "isError": False, "ttlMs": 0, "cacheScope": "private"}
            created = datetime.now(timezone.utc).isoformat()
            self.drive_snapshot = {
                "taskId": "task-reviewed", "createdAt": created, "lastUpdatedAt": created,
                "status": "input_required", "ttlMs": 900 if self.mode == "drive_ttl" else None,
                "pollIntervalMs": 80,
                "inputRequests": {
                    "form": {"method": "elicitation/create", "params": {
                        "message": "Review this label; inert URL https://untrusted.example/ and bidi \u202e.",
                        "requestedSchema": {"type": "object", "properties": {
                            "label": {"type": "string", "minLength": 2}}, "required": ["label"]}}},
                    "roots": {"method": "roots/list"},
                    "sample": {"method": "sampling/createMessage", "params": {
                        "messages": [{"role": "user", "content": {"type": "text", "text": "Supply a reviewed reply"}}],
                        "maxTokens": 16}}}}
            receipt = json.loads(json.dumps(self.drive_snapshot))
            if self.mode == "drive_created_complete":
                receipt["status"] = "completed"
                del receipt["inputRequests"]
                receipt["result"] = {"content": [{"type": "text", "text": "already completed"}],
                                     "isError": False, "com.example/result": {"preserved": True}}
            elif self.mode not in ("drive_receipt", "drive_created_input"):
                receipt["status"] = "working"
                del receipt["inputRequests"]
            receipt.update(resultType="task")
            receipt["_meta"] = {"com.example/receipt": "preserved"}
            receipt["com.example/creation"] = {"preserved": True}
            self.drive_last_snapshot_at = time.monotonic()
            return receipt
        assert self.drive_snapshot is not None, "Task operation preceded creation"
        assert params["taskId"] == "task-reviewed" and "requestState" not in params
        if request["method"] == "tasks/get":
            # The first and every later authoritative read respect the current
            # server minimum, including the first read after creation/update.
            now = time.monotonic()
            assert now - self.drive_last_snapshot_at >= 0.075, "Task polling minimum was shortened"
            self.drive_last_snapshot_at = now
            snapshot = json.loads(json.dumps(self.drive_snapshot))
            snapshot["resultType"] = "complete"
            if self.mode == "drive_changed_identity":
                snapshot["createdAt"] = "2000-01-01T00:00:00Z"
                return snapshot
            if self.drive_updates == 0:
                return snapshot
            if self.drive_updates == 1 and not self.drive_repeated:
                self.drive_repeated = True
                if self.mode == "drive_changed_key":
                    snapshot["inputRequests"]["form"]["params"]["message"] = "Changed descriptor under an answered key"
                return snapshot
            if self.drive_updates == 1:
                snapshot["inputRequests"] = {"followup": {"method": "roots/list"}}
                snapshot["lastUpdatedAt"] = datetime.now(timezone.utc).isoformat()
                return snapshot
            assert self.drive_updates == 2, "Task input update was repeated"
            del snapshot["inputRequests"]
            snapshot["status"] = "completed"
            snapshot["lastUpdatedAt"] = datetime.now(timezone.utc).isoformat()
            snapshot["result"] = {"content": [{"type": "text", "text": "review completed"}],
                                  "isError": False, "com.example/result": {"preserved": True}}
            return snapshot
        assert request["method"] == "tasks/update", "unexpected automatic Task cancellation or other action"
        assert set(params) == {"_meta", "taskId", "inputResponses"}, params
        expected = answer() if self.drive_updates == 0 else {"followup": {"roots": []}}
        assert params["inputResponses"] == expected, params
        assert self.drive_updates < 2, "Task update was replayed"
        self.drive_updates += 1
        if self.mode == "drive_lost_update":
            return None
        return {"resultType": "complete"}

    def task_response(self, request):
        from datetime import datetime, timezone
        params = request["params"]
        assert params["taskId"] == "task-reviewed", params
        assert params["_meta"]["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"
        assert params["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]["io.modelcontextprotocol/tasks"] == {}
        assert "requestState" not in params
        if request["method"] == "tasks/get":
            assert self.task_get_id is None, "interactive update must read exactly one snapshot"
            self.task_get_id = request["id"]
            if self.mode == "task_deadline":
                time.sleep(1.2)
            created = datetime.now(timezone.utc).isoformat()
            result = {"resultType": "complete", "taskId": "task-reviewed",
                      "status": "input_required", "createdAt": created,
                      "lastUpdatedAt": created, "ttlMs": None}
            schema = {"type": "object", "properties": {"label": {"type": "string", "minLength": 2}},
                      "required": ["label"]}
            message = "Review this label; inert URL https://untrusted.example/ and bidi \u202e."
            if self.mode == "oversized":
                message = "x" * (70 * 1024)
            if self.mode == "secret_form":
                schema["description"] = "Enter your private key"
            result["inputRequests"] = {
                "form": {"method": "elicitation/create", "params": {"message": message, "requestedSchema": schema}},
                "roots": {"method": "roots/list"},
                "sample": {"method": "sampling/createMessage", "params": {
                    "messages": [{"role": "user", "content": {"type": "text", "text": "Supply a reviewed reply"}}],
                    "maxTokens": 16}}}
            if self.mode == "task_url":
                result["inputRequests"]["url"] = {"method": "elicitation/create", "params": {
                    "mode": "url", "message": "Open a page", "url": "https://untrusted.example/",
                    "elicitationId": "url-request"}}
            if self.mode == "task_wrong_id":
                result["taskId"] = "different-task"
            if self.mode in ("task_working", "task_terminal"):
                del result["inputRequests"]
                result["status"] = "working" if self.mode == "task_working" else "completed"
                if self.mode == "task_terminal":
                    result["result"] = {"content": [{"type": "text", "text": "done"}]}
            if self.mode == "task_expired":
                result["createdAt"] = result["lastUpdatedAt"] = "2020-01-01T00:00:00Z"
                result["ttlMs"] = 1
            if self.mode == "task_ttl":
                result["ttlMs"] = 1000
            return result
        assert request["method"] == "tasks/update", request
        assert self.task_get_id is not None and request["id"] != self.task_get_id
        assert not self.calls, "input update was replayed"
        assert params["inputResponses"] == answer("decline" if self.mode == "decline" else "accept")
        assert set(params) == {"_meta", "taskId", "inputResponses"}, params
        self.calls.append(request)
        if self.mode == "lost_update":
            return None
        return {"resultType": "complete"}

def envelope(request, result):
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}

class WebSocketPeer:
    def __init__(self, peer):
        self.peer = peer
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.listener.settimeout(0.05)
        self.endpoint = "ws://127.0.0.1:" + str(self.listener.getsockname()[1]) + "/mcp"
        self.connections = 0
        self.closes = 0
        self.errors = []
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    @staticmethod
    def read_exact(stream, count):
        result = bytearray()
        while len(result) < count:
            chunk = stream.recv(count - len(result))
            if not chunk:
                raise EOFError("WebSocket peer closed without its close frame")
            result.extend(chunk)
        return bytes(result)

    @staticmethod
    def send(stream, opcode, payload):
        assert len(payload) <= 1024 * 1024
        header = bytes([0x80 | opcode])
        if len(payload) < 126:
            header += bytes([len(payload)])
        elif len(payload) <= 65535:
            header += b"\x7e" + struct.pack("!H", len(payload))
        else:
            header += b"\x7f" + struct.pack("!Q", len(payload))
        stream.sendall(header + payload)

    def connection(self, stream):
        stream.settimeout(12)
        upgrade = bytearray()
        while not upgrade.endswith(b"\r\n\r\n"):
            upgrade.extend(self.read_exact(stream, 1))
            assert len(upgrade) <= 16384, "unbounded WebSocket upgrade"
        lines = upgrade.decode("ascii").split("\r\n")
        assert lines[0] == "GET /mcp HTTP/1.1", lines[0]
        headers = {key.lower(): value.strip()
                   for key, value in (line.split(":", 1) for line in lines[1:] if line)}
        assert headers["upgrade"].lower() == "websocket"
        assert "upgrade" in headers["connection"].lower()
        assert headers["sec-websocket-version"] == "13"
        assert len(base64.b64decode(headers["sec-websocket-key"], validate=True)) == 16
        accept = base64.b64encode(hashlib.sha1(
            (headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
        ).digest())
        stream.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                       b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        while True:
            first, second = self.read_exact(stream, 2)
            assert first & 0xF0 == 0x80, "expected one complete uncompressed frame"
            assert second & 0x80, "client frame was not masked"
            opcode = first & 0x0F
            size = second & 0x7F
            if size == 126:
                size = struct.unpack("!H", self.read_exact(stream, 2))[0]
            elif size == 127:
                size = struct.unpack("!Q", self.read_exact(stream, 8))[0]
            assert size <= 1024 * 1024, "unbounded WebSocket frame"
            mask = self.read_exact(stream, 4)
            payload = self.read_exact(stream, size)
            payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            if opcode == 8:
                assert size <= 125
                self.closes += 1
                try:
                    self.send(stream, 8, payload)
                except (BrokenPipeError, ConnectionResetError):
                    # Native bounded cleanup may release both I/O halves as
                    # soon as its complete Close has been written.
                    pass
                return
            if opcode == 9:
                assert size <= 125
                self.send(stream, 10, payload)
                continue
            if opcode == 10:
                continue
            assert opcode == 1, "MCP must use JSON text frames"
            request = json.loads(payload)
            result = self.peer.respond(request)
            if result is not None:
                self.send(stream, 1, json.dumps(envelope(request, result)).encode())

    def serve(self):
        try:
            while not self.stopping.is_set():
                try:
                    stream, _ = self.listener.accept()
                except socket.timeout:
                    continue
                self.connections += 1
                with stream:
                    self.connection(stream)
        except BaseException as error:
            self.errors.append(type(error).__name__ + ": " + str(error))

    def finish(self, expected_connections):
        self.stopping.set()
        self.thread.join(timeout=2)
        assert not self.thread.is_alive(), "WebSocket connection was not closed by the CLI"
        # Count any unexpected reconnect still queued when the command exited.
        self.listener.setblocking(False)
        try:
            while True:
                stream, _ = self.listener.accept()
                self.connections += 1
                stream.close()
        except BlockingIOError:
            pass
        finally:
            self.listener.close()
        assert not self.errors, self.errors
        assert self.connections == expected_connections, self.connections
        assert self.closes == expected_connections, self.closes

def requests(log, method):
    if not pathlib.Path(log).exists():
        return []
    return [json.loads(line) for line in pathlib.Path(log).read_text().splitlines()
            if json.loads(line)["request"]["method"] == method]

def no_live_child(pid):
    for _ in range(100):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        stat = pathlib.Path("/proc") / str(pid) / "stat"
        if stat.exists() and stat.read_text(errors="replace").rsplit(")", 1)[1].split()[0] == "Z":
            return
        time.sleep(0.01)
    raise AssertionError("owned stdio peer still alive after CLI cleanup: " + str(pid))

def no_live_group(pgid):
    assert pgid > 1 and pgid != os.getpgrp(), "fixture group is not owned by the CLI"
    for _ in range(100):
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        if pathlib.Path("/proc").is_dir():
            live = False
            for entry in pathlib.Path("/proc").iterdir():
                if not entry.name.isdecimal():
                    continue
                try:
                    fields = (entry / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()
                    live |= int(fields[2]) == pgid and fields[0] != "Z"
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    pass
            if not live:
                return
        time.sleep(0.01)
    raise AssertionError("owned stdio process group still alive after CLI cleanup: " + str(pgid))

def run(binary, directory, transport, method, mode):
    directory = pathlib.Path(directory)
    log = directory / "peer.jsonl"
    peer = Peer(mode, method, log)
    httpd = None
    websocket = None
    if transport == "http":
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                result = peer.respond(request)
                body = b"" if result is None else json.dumps(envelope(request, result)).encode()
                self.send_response(202 if result is None else 200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True
            def log_message(self, *args):
                pass
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        endpoint = ["--http-url", "http://127.0.0.1:" + str(httpd.server_port) + "/mcp"]
        if mode == "no_terminal_bearer":
            endpoint = ["--http-url", endpoint[1].replace("http://", "https://", 1),
                        "--bearer-token-file", str(directory / "unopened-private-credential")]
    elif transport == "websocket":
        websocket = WebSocketPeer(peer)
        endpoint = ["--websocket-url", websocket.endpoint]
        if mode == "no_terminal_bearer":
            endpoint = ["--websocket-url", websocket.endpoint.replace("ws://", "wss://", 1),
                        "--bearer-token-file", str(directory / "unopened-private-credential")]
    else:
        endpoint = ["--server", sys.executable]
        for argument in [str(pathlib.Path(__file__).resolve()), "peer", mode, method, str(log)]:
            endpoint += ["--server-arg=" + argument]
    timeout = "2" if mode in ("timeout", "deadline", "task_deadline", "lost_update",
                             "drive_timeout", "drive_lost_update") else "8"
    if method == "tasks/update":
        command = [binary, "tasks", "update", "task-reviewed", "--interactive"] + endpoint
        command += ["--timeout", timeout, "--json"]
    else:
        command = {"tools/call": ["call", "review", "--arguments", '{"message":"unchanged"}'],
                   "resources/read": ["read", "test://review"],
                   "prompts/get": ["prompt", "review", "--arguments", '{"name":"Ada"}']}[method]
        command = [binary] + command + endpoint + ["--protocol-policy", "modern-only", "--interactive-input",
            "--input-capability", "roots", "--timeout", timeout, "--json"]
        if mode != "drive_unselected":
            command += ["--input-capability", "elicitation-form", "--input-capability", "sampling"]
        if mode.startswith("drive_"):
            command += ["--accept-task" if mode == "drive_receipt" else "--wait"]
    if mode == "url_capability":
        command += ["--input-capability", "elicitation-url"]
    child = None
    master = slave = None
    started = time.monotonic()
    terminal = bytearray()
    prompts = 0
    try:
        if mode in ("no_terminal", "no_terminal_bearer", "url_capability"):
            completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, start_new_session=True, timeout=6)
            assert completed.returncode != 0
            assert not log.exists() or not log.read_text(), "admission refusal contacted the peer"
            expected = "transaction URL policy" if mode == "url_capability" else "controlling terminal"
            if method == "tasks/update":
                assert completed.stdout == b"", completed.stdout
                assert expected.encode() in completed.stderr, completed.stderr
            else:
                output = json.loads(completed.stdout)
                assert output["success"] is False
                assert expected in output["error"]["message"], output
            return
        master, slave = pty.openpty()
        settings = termios.tcgetattr(slave)
        settings[3] |= termios.ICANON | termios.ECHO | termios.ISIG
        termios.tcsetattr(slave, termios.TCSANOW, settings)
        launcher = "background" if mode == "background" else "terminal"
        command = [sys.executable, str(pathlib.Path(__file__).resolve()), launcher] + command
        child = subprocess.Popen(command, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 start_new_session=True, close_fds=True)
        os.close(slave)
        slave = None
        os.set_blocking(master, False)
        deadline = time.monotonic() + 12
        while child.poll() is None:
            assert time.monotonic() < deadline, "CLI exceeded harness deadline"
            readable, _, _ = select.select([master], [], [], 0.05)
            if readable:
                try:
                    chunk = os.read(master, 8192)
                except OSError as error:
                    if error.errno == errno.EIO:
                        chunk = b""
                    else:
                        raise
                terminal.extend(chunk)
                assert len(terminal) <= 512 * 1024
            while terminal.count(PROMPT) > prompts:
                prompts += 1
                if mode.startswith("drive_"):
                    # Every Task callback reviews exactly one typed descriptor.
                    # Parse the inert local review instead of assuming callback
                    # scheduling order; the SDK may poll all three concurrently.
                    displayed = bytes(terminal).rsplit(b"MCP input review. Peer text below is inert JSON.", 1)[1]
                    document, _ = json.JSONDecoder().raw_decode(displayed.decode().lstrip())
                    batch = document["inputRequests"]
                    if "initial" in batch:
                        assert prompts == 1 and set(batch) == {"initial"}
                        os.write(master, b'{"initial":{"roots":[]}}\n')
                    elif mode == "drive_cancel":
                        os.write(master, b"/cancel\n")
                    elif mode == "drive_signal":
                        child.send_signal(signal.SIGINT)
                    elif mode in ("drive_timeout", "drive_ttl"):
                        pass
                    else:
                        assert set(batch) == {"input"}, "Task terminal reviews overlapped"
                        kind = batch["input"]["method"]
                        chosen = {"roots/list": answer()["roots"],
                                  "elicitation/create": answer()["form"],
                                  "sampling/createMessage": answer()["sample"]}[kind]
                        os.write(master, json.dumps({"input": chosen}).encode() + b"\n")
                elif mode == "cancel":
                    os.write(master, b"/cancel\n")
                elif mode in ("signal", "terminate"):
                    child.send_signal(signal.SIGINT if mode == "signal" else signal.SIGTERM)
                elif mode in ("timeout", "task_ttl"):
                    pass
                elif mode == "task_deadline":
                    # Snapshot acquisition already spent 1.2s of this same
                    # command's 2s budget; reviewing cannot restart that clock.
                    time.sleep(0.9)
                    if child.poll() is None:
                        try:
                            os.write(master, json.dumps(answer()).encode() + b"\n")
                        except OSError as error:
                            if error.errno != errno.EIO:
                                raise
                elif mode == "deadline":
                    if prompts == 1:
                        time.sleep(1.2)
                        os.write(master, json.dumps(answer()).encode() + b"\n")
                    elif prompts == 2:
                        # This answer is after the original 2s deadline but
                        # before a wrongly renewed 2s continuation budget.
                        time.sleep(0.9)
                        if child.poll() is None:
                            try:
                                os.write(master, json.dumps(answer()).encode() + b"\n")
                            except OSError as error:
                                if error.errno != errno.EIO:
                                    raise
                elif mode == "queued":
                    if prompts == 1:
                        # Queue a whole answer for the next reused-key batch,
                        # without a newline: nonblocking reads cannot drain it.
                        draft = json.dumps(answer()).encode()
                        os.write(master, draft + b"\n" + draft)
                    elif prompts == 2:
                        assert len(requests(log, method)) == 2
                        os.write(master, b"\n")
                    else:
                        assert len(requests(log, method)) == 2, "unreviewed partial line became a continuation"
                        os.write(master, b"/cancel\n")
                elif mode == "correct" and prompts <= 4:
                    expected_calls = 0 if method == "tasks/update" else 1
                    assert len(requests(log, method)) == expected_calls, "invalid draft was submitted"
                    if prompts == 1:
                        draft = b'{"roots":{"roots":[]}}'
                    elif prompts == 2:
                        draft = b'{"roots":{"roots":[]},"roots":{"roots":[]}}'
                    else:
                        invalid = answer()
                        invalid["form"]["content"] = {"label": "x"} if prompts == 3 else {"label": "ok", "extra": "private"}
                        draft = json.dumps(invalid).encode()
                    os.write(master, draft + b"\n")
                else:
                    os.write(master, json.dumps(answer("decline" if mode == "decline" else "accept")).encode() + b"\n")
        stdout, stderr = child.communicate(timeout=2)
        elapsed = time.monotonic() - started
        (directory / "terminal.txt").write_bytes(terminal)
        (directory / "stdout.txt").write_bytes(stdout)
        (directory / "stderr.txt").write_bytes(stderr)
        errors = log.with_suffix(".errors")
        if errors.exists():
            raise AssertionError("independent peer rejected wire/state: " + errors.read_text())
        assert STATE.encode() not in terminal + stdout + stderr
        assert b"opaque-state-canary" not in terminal + stdout + stderr
        assert b"requestState" not in terminal + stdout + stderr
        assert b"\xe2\x80\xae" not in terminal, "peer bidi control reached terminal"
        assert b"https://untrusted.example/" not in terminal, "peer URL was linkified"
        if mode == "background":
            assert child.returncode != 0
            assert not log.exists() or not log.read_text(), "background admission contacted the peer"
            if method == "tasks/update":
                assert stdout == b"", stdout
                assert b"foreground terminal process group" in stderr, stderr
            else:
                output = json.loads(stdout)
                assert "foreground terminal process group" in output["error"]["message"], output
            return
        if websocket is not None and prompts:
            assert b'"transport": "websocket"' in terminal
            assert json.dumps(websocket.endpoint).encode().replace(b"/", b"\\/") in terminal
        observed = requests(log, "tasks/get" if method == "tasks/update" else method)
        assert observed, "the selected operation never reached its peer"
        if mode.startswith("drive_"):
            reads = requests(log, "tasks/get")
            updates = requests(log, "tasks/update")
            assert len(observed) == 2, "Task creation escaped its one initial MRTR continuation"
            assert not requests(log, "tasks/cancel"), "local stopping cancelled remote work"
            assert b"reviewed sample" not in stdout + stderr, "Task answers leaked into command output"
            documents = [json.loads(line) for line in stdout.splitlines()]
            assert documents, (stdout, stderr)
            if mode == "drive_core_complete":
                assert child.returncode == 0 and len(documents) == 1, (stdout, stderr)
                assert documents[0]["resultType"] == "complete"
                assert not reads and not updates and prompts == 1
            else:
                receipt = documents[0]
                assert receipt["resultType"] == "task" and receipt["taskId"] == "task-reviewed"
                assert receipt["_meta"]["com.example/receipt"] == "preserved"
                assert receipt["com.example/creation"] == {"preserved": True}
                if mode in ("drive_receipt", "drive_created_complete"):
                    assert child.returncode == 0 and len(documents) == 1, (stdout, stderr)
                    assert receipt["status"] == ("completed" if mode == "drive_created_complete" else "input_required")
                    assert not reads and not updates and prompts == 1, "receipt/terminal creation unexpectedly drove Task inputs"
                    if mode == "drive_created_complete":
                        assert receipt["result"]["com.example/result"] == {"preserved": True}
                else:
                    assert len(documents) == 2, (stdout, stderr)
                    latest = documents[-1]
                    assert latest["taskId"] == receipt["taskId"]
                    assert latest["createdAt"] == receipt["createdAt"], "replaced Task snapshot gained custody"
                    assert "resultType" not in latest and "_meta" not in latest
                    if mode in ("drive_happy", "drive_created_input"):
                        assert child.returncode == 0, (stdout, stderr, terminal)
                        assert latest["status"] == "completed"
                        assert latest["result"]["com.example/result"] == {"preserved": True}
                        assert len(updates) == 2 and prompts == 5, "repeated acknowledged inputs were reviewed or submitted twice"
                        assert len(reads) == (3 if mode == "drive_created_input" else 4)
                    else:
                        assert child.returncode != 0 and b"Error:" in stderr, (stdout, stderr)
                        assert len(updates) == (1 if mode in ("drive_lost_update", "drive_changed_key") else 0)
                        if mode in ("drive_changed_identity", "drive_unselected"):
                            assert prompts == 1, "invalid owner/capability reached a Task Host callback"
                        elif mode in ("drive_changed_key", "drive_lost_update"):
                            assert prompts == 4, "answered or uncertain input was repeated"
                        else:
                            assert prompts == 2, "cancellation failed to drop queued terminal callbacks"
                        if mode in ("drive_cancel", "drive_signal"):
                            assert b"[-32004]" in stderr, stderr
                        if mode in ("drive_timeout", "drive_ttl", "drive_lost_update"):
                            assert elapsed < 4, "Task review extended its original command or retention bound"
        elif method == "tasks/update":
            updates = requests(log, "tasks/update")
            assert len(observed) == 1, "Task input snapshot was polled or replayed"
            assert b"reviewed sample" not in stdout + stderr, "Task answers leaked into command output"
            if mode in ("happy", "correct", "decline"):
                assert child.returncode == 0, (stdout, stderr, terminal)
                assert len(updates) == 1
                output = json.loads(stdout)
                assert output["event"] == "update-acknowledged" and output["data"]["resultType"] == "complete", output
                assert prompts == (5 if mode == "correct" else 1)
            else:
                assert child.returncode != 0, (stdout, stderr, terminal)
                assert len(updates) == (1 if mode == "lost_update" else 0)
                assert stdout == b"", stdout
                assert b"Error:" in stderr, stderr
                if mode in ("cancel", "signal", "terminate"):
                    assert b"[-32004]" in stderr, stderr
                if mode == "lost_update":
                    assert b"[-32603]" in stderr and b"retried" in stderr, stderr
                if mode in ("timeout", "task_deadline", "task_ttl"):
                    assert elapsed < 4, "Task terminal review extended its original deadline or TTL"
                if mode in ("oversized", "secret_form", "task_url", "task_wrong_id",
                            "task_working", "task_terminal", "task_expired"):
                    assert prompts == 0, "unreviewable Task input was offered for approval"
        elif mode in ("happy", "correct", "decline", "state_only"):
            assert child.returncode == 0, (stdout, stderr, terminal)
            assert len(observed) == (3 if mode == "state_only" else 2)
            assert json.loads(stdout)["resultType"] == "complete"
            assert prompts == (5 if mode == "correct" else 1)
        else:
            assert child.returncode != 0, (stdout, stderr)
            assert len(observed) == (2 if mode in ("queued", "deadline") else 1)
            output = json.loads(stdout)
            assert output["success"] is False
            if mode in ("cancel", "signal", "queued"):
                assert output["error"]["code"] == -32004, output
            if mode in ("timeout", "deadline"):
                assert elapsed < 4, "interactive continuation reset the original deadline"
            if mode in ("oversized", "secret_form"):
                assert prompts == 0, "unreviewable input was offered for approval"
            if mode == "queued":
                assert prompts == 3, "partial stale input was not rejected after flush"
        if transport == "stdio":
            for pid in {entry["pid"] for entry in observed}:
                no_live_child(pid)
            for pgid in {entry["pgid"] for entry in observed}:
                no_live_group(pgid)
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.communicate(timeout=2)
        if transport == "stdio":
            observed_method = "tasks/get" if method == "tasks/update" else method
            for pgid in {entry["pgid"] for entry in requests(log, observed_method)}:
                if pgid > 1 and pgid != os.getpgrp():
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        for descriptor in (master, slave):
            if descriptor is not None:
                os.close(descriptor)
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if websocket is not None:
            websocket.finish(0 if mode in (
                "no_terminal", "no_terminal_bearer", "background", "url_capability"
            ) else 1)

if sys.argv[1] == "terminal":
    # Claim the controlling terminal after exec, avoiding Python preexec_fn
    # in the multithreaded parent that runs the independent HTTP peer.
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    os.execv(sys.argv[2], sys.argv[2:])
elif sys.argv[1] == "background":
    # This launcher owns the terminal foreground group. The actual CLI is a
    # distinct background group and must refuse before spawning/contacting.
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    completed = subprocess.run(sys.argv[2:], process_group=0, timeout=4)
    sys.exit(completed.returncode if completed.returncode >= 0 else 1)
elif sys.argv[1] == "peer":
    mode, method, log = sys.argv[2:]
    peer = Peer(mode, method, log)
    for line in sys.stdin:
        request = json.loads(line)
        result = peer.respond(request)
        if result is not None:
            print(json.dumps(envelope(request, result)), flush=True)
else:
    run(*sys.argv[2:])
"#;

fn directory() -> PathBuf {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after Unix epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "fastmcp-interactive-input-{}-{timestamp}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("create isolated terminal test directory");
    path
}

fn run(transport: &str, method: &str, mode: &str) {
    let directory = directory();
    let script = directory.join("interactive_peer.py");
    std::fs::write(&script, HARNESS).expect("write independent terminal and wire peer");
    let output = Command::new("python3")
        .arg(&script)
        .arg("run")
        .arg(env!("CARGO_BIN_EXE_fastmcp"))
        .arg(&directory)
        .args([transport, method, mode])
        .output()
        .expect("run independent PTY harness");
    assert!(
        output.status.success(),
        "{transport} {method} {mode}; retained fixtures: {}\nstdout: {}\nstderr: {}",
        directory.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn interactive_cli_completes_tools_resources_and_prompts_on_the_original_connection() {
    for transport in ["stdio", "http"] {
        for method in ["tools/call", "resources/read", "prompts/get"] {
            run(transport, method, "happy");
        }
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_calls_continue_initial_mrtr_then_drive_all_input_kinds_once() {
    let mut transports = vec!["stdio", "http"];
    if cfg!(feature = "websocket-experimental") {
        transports.push("websocket");
    }
    for transport in transports {
        for mode in [
            "drive_happy",
            "drive_created_input",
            "drive_created_complete",
            "drive_core_complete",
            "drive_receipt",
        ] {
            run(transport, "tools/call", mode);
        }
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_calls_preserve_receipts_when_review_is_cancelled_or_expires() {
    let mut transports = vec!["stdio", "http"];
    if cfg!(feature = "websocket-experimental") {
        transports.push("websocket");
    }
    for transport in transports {
        for mode in ["drive_cancel", "drive_signal", "drive_timeout", "drive_ttl"] {
            run(transport, "tools/call", mode);
        }
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_calls_refuse_replaced_identity_changed_keys_and_unselected_inputs() {
    let mut transports = vec!["stdio", "http"];
    if cfg!(feature = "websocket-experimental") {
        transports.push("websocket");
    }
    for transport in transports {
        for mode in [
            "drive_changed_identity",
            "drive_changed_key",
            "drive_unselected",
        ] {
            run(transport, "tools/call", mode);
        }
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_calls_never_repeat_a_lost_input_update() {
    let mut transports = vec!["stdio", "http"];
    if cfg!(feature = "websocket-experimental") {
        transports.push("websocket");
    }
    for transport in transports {
        run(transport, "tools/call", "drive_lost_update");
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_updates_review_and_submit_once_on_each_original_connection() {
    let mut transports = vec!["stdio", "http"];
    if cfg!(feature = "websocket-experimental") {
        transports.push("websocket");
    }
    for transport in transports {
        for mode in ["happy", "correct", "decline", "lost_update"] {
            run(transport, "tasks/update", mode);
        }
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_updates_refuse_invalid_phases_identity_and_unreviewable_batches() {
    let mut transports = vec!["stdio", "http"];
    if cfg!(feature = "websocket-experimental") {
        transports.push("websocket");
    }
    for transport in transports {
        for mode in [
            "task_wrong_id",
            "task_working",
            "task_terminal",
            "task_expired",
            "oversized",
            "secret_form",
            "task_url",
        ] {
            run(transport, "tasks/update", mode);
        }
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_updates_cancellation_deadlines_and_retention_prevent_submission() {
    let mut transports = vec!["stdio", "http"];
    if cfg!(feature = "websocket-experimental") {
        transports.push("websocket");
    }
    for transport in transports {
        for mode in [
            "cancel",
            "signal",
            "terminate",
            "timeout",
            "task_deadline",
            "task_ttl",
        ] {
            run(transport, "tasks/update", mode);
        }
    }
}

#[cfg(feature = "tasks")]
#[test]
fn interactive_task_updates_require_foreground_terminal_before_credentials_or_peer_effects() {
    for transport in ["stdio", "http"] {
        for mode in ["no_terminal", "background"] {
            run(transport, "tasks/update", mode);
        }
    }
    run("http", "tasks/update", "no_terminal_bearer");
    if cfg!(feature = "websocket-experimental") {
        for mode in ["no_terminal", "no_terminal_bearer", "background"] {
            run("websocket", "tasks/update", mode);
        }
    }
}

#[test]
fn interactive_cli_corrections_declines_and_state_only_rounds_preserve_the_exchange() {
    for transport in ["stdio", "http"] {
        for mode in ["correct", "decline", "state_only"] {
            run(transport, "tools/call", mode);
        }
    }
}

#[test]
fn interactive_cli_cancellation_and_deadlines_never_submit_unapproved_continuations() {
    for transport in ["stdio", "http"] {
        for mode in ["cancel", "signal", "timeout", "deadline"] {
            run(transport, "tools/call", mode);
        }
    }
}

#[test]
fn interactive_cli_flushes_partial_canonical_input_before_a_reused_key_round() {
    for transport in ["stdio", "http"] {
        run(transport, "tools/call", "queued");
    }
}

#[test]
fn interactive_cli_refuses_headless_and_url_capability_before_contact() {
    for transport in ["stdio", "http"] {
        for mode in ["no_terminal", "background", "url_capability"] {
            run(transport, "tools/call", mode);
        }
    }
}

#[test]
fn interactive_cli_never_offers_secret_or_truncated_forms_for_approval() {
    for transport in ["stdio", "http"] {
        for mode in ["secret_form", "oversized"] {
            run(transport, "tools/call", mode);
        }
    }
}

#[cfg(feature = "websocket-experimental")]
#[test]
fn interactive_websocket_cli_completes_tools_resources_and_prompts_on_one_connection() {
    for method in ["tools/call", "resources/read", "prompts/get"] {
        run("websocket", method, "happy");
    }
}

#[cfg(feature = "websocket-experimental")]
#[test]
fn interactive_websocket_cli_preserves_review_edits_declines_and_state_only_rounds() {
    for mode in ["correct", "decline", "state_only"] {
        run("websocket", "tools/call", mode);
    }
}

#[cfg(feature = "websocket-experimental")]
#[test]
fn interactive_websocket_cli_cancellation_and_deadlines_never_submit_unapproved_continuations() {
    for mode in ["cancel", "signal", "timeout", "deadline", "queued"] {
        run("websocket", "tools/call", mode);
    }
}

#[cfg(feature = "websocket-experimental")]
#[test]
fn interactive_websocket_cli_refuses_unapproved_and_unreviewable_input() {
    for mode in [
        "no_terminal",
        "no_terminal_bearer",
        "background",
        "url_capability",
        "secret_form",
        "oversized",
    ] {
        run("websocket", "tools/call", mode);
    }
}
