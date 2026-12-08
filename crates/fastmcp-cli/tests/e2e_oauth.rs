//! Packaged CLI OAuth through HTTPS, a real controlling terminal, a PKCE
//! authorization server and the framework's independently running MCP server.

#![cfg(all(unix, feature = "e2e-fixture", feature = "native-tls-roots"))]

use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn run(mode: &str) {
    let directory = std::env::temp_dir().join(format!(
        "fastmcp-cli-oauth-{}-{}-{}",
        std::process::id(),
        NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let harness = directory.join("oauth_peer.py");
    std::fs::write(&harness, HARNESS).unwrap();
    let output = Command::new("python3")
        .arg(&harness)
        .arg(env!("CARGO_BIN_EXE_fastmcp"))
        .arg(env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server"))
        .arg(mode)
        .current_dir(&directory)
        .output()
        .expect("Python OAuth/PTY peer must run");
    std::fs::write(directory.join("harness.stdout"), &output.stdout).unwrap();
    std::fs::write(directory.join("harness.stderr"), &output.stderr).unwrap();
    assert!(output.status.success(), "OAuth {mode} observations at {}: {}",
        directory.display(), String::from_utf8_lossy(&output.stderr));
    let observed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(observed["mode"], mode);
    assert_eq!(observed["verified"], true);
}

#[test]
fn cli_oauth_https_pkce_refresh_and_core_operations_positive() {
    run("positive");
}

#[test]
fn cli_oauth_wrong_callback_issuer_prevents_redemption_and_dispatch() {
    run("wrong_issuer");
}

#[test]
fn cli_oauth_declined_terminal_approval_prevents_browser_and_dispatch() {
    run("decline");
}

#[test]
fn cli_oauth_unauthorized_action_is_never_refreshed_or_replayed() {
    run("unauthorized");
}

#[test]
fn cli_oauth_requires_terminal_before_metadata_or_credential_effects() {
    run("no_terminal");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_receipt_does_not_observe_or_cancel_remote_work() {
    run("task_receipt");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_wait_refreshes_and_completes_without_recreating_work() {
    run("task_wait");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_wait_preserves_core_results() {
    run("task_core");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_wait_reports_tool_errors_and_required_input_without_effects() {
    run("task_tool_error");
    run("task_input");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_wait_refuses_unauthorized_reads_and_changed_identity() {
    run("task_poll_unauthorized");
    run("task_changed_identity");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_wait_preserves_receipt_when_retention_expires_or_interrupted() {
    run("task_expired");
    run("task_interrupt");
}

const HARNESS: &str = r#"
import base64, errno, fcntl, hashlib, http.client, http.server, json, os, pathlib
import pty, select, secrets, signal, socket, ssl, subprocess, sys, termios, threading, time
import urllib.error, urllib.parse, urllib.request

if sys.argv[1] == 'terminal':
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    os.tcsetpgrp(0, os.getpgrp())
    os.execv(sys.argv[2], sys.argv[2:])

binary, fixture, mode = sys.argv[1:]
root = pathlib.Path.cwd()
(root / 'ca.cnf').write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3_ca\n[dn]\nCN=CLI OAuth test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n')
(root / 'leaf.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
for name, args in [
    ('ca', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-config','ca.cnf']),
    ('leaf', ['req','-newkey','rsa:2048','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=localhost']),
    ('sign', ['x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out','leaf.pem','-days','1','-extfile','leaf.ext']),
]:
    with (root / ('openssl-' + name + '.stdout')).open('wb') as out, (root / ('openssl-' + name + '.stderr')).open('wb') as err:
        subprocess.run(['openssl'] + args, check=True, stdout=out, stderr=err, timeout=20)
(root / 'empty-roots').mkdir()
task_mode = mode.startswith('task_')
backend = subprocess.Popen([fixture, '--http-tasks-ready' if task_mode else '--http-ready', str(root / 'backend.ready')],
    stdout=(root / 'backend.stdout').open('wb'), stderr=(root / 'backend.stderr').open('wb'), start_new_session=True)
server = None
events, private_values, codes = [], [], {}
lock = threading.RLock()
access = refresh = None
token_generation = 0
login_count = 0
delayed = False
peer_errors = []

def one(fields, key):
    values = fields[key]
    assert len(values) == 1
    return values[0]

class Peer(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def respond(self, status, value, headers=None):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Content-Length', str(len(body)))
        for key, value in (headers or {}).items(): self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
    def do_GET(self):
        try: self.get()
        except BaseException as error:
            peer_errors.append(type(error).__name__ + ': ' + str(error))
            raise
    def get(self):
        parsed = urllib.parse.urlsplit(self.path)
        with lock: events.append({'kind':'get', 'path':parsed.path})
        if parsed.path in ['/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource']:
            return self.respond(200, {'resource':resource, 'authorization_servers':[issuer], 'scopes_supported':['tools:read'], 'bearer_methods_supported':['header']})
        if parsed.path in ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']:
            return self.respond(200, {'issuer':issuer, 'authorization_endpoint':issuer+'/authorize', 'token_endpoint':issuer+'/token',
                'response_types_supported':['code'], 'response_modes_supported':['query'], 'grant_types_supported':['authorization_code','refresh_token'],
                'token_endpoint_auth_methods_supported':['none'], 'code_challenge_methods_supported':['S256'],
                'authorization_response_iss_parameter_supported':True, 'scopes_supported':['tools:read'], 'protected_resources':[resource]})
        assert parsed.path == '/authorize'
        fields = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        assert one(fields, 'client_id') == 'cli-native' and one(fields, 'resource') == resource
        assert one(fields, 'response_type') == 'code' and one(fields, 'code_challenge_method') == 'S256'
        assert one(fields, 'scope') == 'tools:read'
        redirect = one(fields, 'redirect_uri')
        target = urllib.parse.urlsplit(redirect)
        assert target.scheme == 'http' and target.hostname in ['127.0.0.1','::1'] and target.port
        assert target.path == '/oauth/callback' and not target.query and not target.fragment
        code = secrets.token_urlsafe(24)
        with lock:
            codes[code] = {'redirect':redirect, 'challenge':one(fields,'code_challenge')}
            private_values.extend([code, one(fields,'state'), one(fields,'code_challenge')])
        location = redirect + '?' + urllib.parse.urlencode({'code':code, 'state':one(fields,'state'),
            'iss':'https://different-issuer.example' if mode == 'wrong_issuer' else issuer})
        self.respond(302, {}, {'Location':location})
    def do_POST(self):
        try: self.post()
        except BaseException as error:
            peer_errors.append(type(error).__name__ + ': ' + str(error))
            raise
    def post(self):
        global access, refresh, token_generation, login_count, delayed
        length = int(self.headers['Content-Length'])
        assert 0 < length <= 1048576
        body = self.rfile.read(length)
        if self.path == '/token':
            fields = urllib.parse.parse_qs(body.decode(), keep_blank_values=True)
            assert one(fields,'client_id') == 'cli-native' and one(fields,'resource') == resource
            assert 'Authorization' not in self.headers
            grant = one(fields,'grant_type')
            with lock:
                if grant == 'authorization_code':
                    original = codes.pop(one(fields,'code'))
                    assert one(fields,'redirect_uri') == original['redirect']
                    verifier = one(fields,'code_verifier')
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
                    assert challenge == original['challenge'], 'S256 binding'
                    login_count += 1
                    private_values.append(verifier)
                else:
                    assert grant == 'refresh_token' and one(fields,'refresh_token') == refresh
                token_generation += 1
                access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
                private_values.extend([access, refresh])
                events.append({'kind':'token', 'grant':grant, 'generation':token_generation})
                lifetime = 6 if mode in ['positive','task_wait'] and token_generation == 1 else 3600
                value = {'access_token':access, 'refresh_token':refresh, 'token_type':'Bearer', 'expires_in':lifetime, 'scope':'tools:read'}
            return self.respond(200, value)
        assert self.path == '/mcp'
        request = json.loads(body)
        authorized = access is not None and self.headers.get('Authorization') == 'Bearer ' + access
        with lock: events.append({'kind':'mcp', 'method':request['method'], 'authorized':authorized,
            'generation':token_generation, 'time':time.monotonic()})
        assert authorized, 'resource-bound bearer'
        if mode == 'unauthorized' and request['method'] == 'tools/call':
            return self.respond(401, {'error':'invalid_token'})
        if mode == 'task_poll_unauthorized' and request['method'] == 'tasks/get':
            return self.respond(401, {'error':'invalid_token'})
        if mode == 'positive' and request['method'] == 'tools/list' and not delayed:
            delayed = True
            time.sleep(3.2)
        connection = http.client.HTTPConnection(backend_url.hostname, backend_url.port, timeout=15)
        try:
            headers = {key:value for key,value in self.headers.items() if key.lower() not in ['host','connection','authorization']}
            connection.request('POST', '/mcp', body, headers)
            response = connection.getresponse()
            payload = response.read(8 * 1024 * 1024 + 1)
            assert len(payload) <= 8 * 1024 * 1024
            if mode == 'task_changed_identity' and request['method'] == 'tasks/get':
                document = json.loads(payload)
                document['result']['createdAt'] = '2099-01-01T00:00:00Z'
                payload = json.dumps(document).encode()
            if mode == 'task_expired' and request['method'] == 'tools/call':
                document = json.loads(payload)
                document['result']['createdAt'] = '2020-01-01T00:00:00Z'
                document['result']['ttlMs'] = 1
                payload = json.dumps(document).encode()
            if task_mode and request['method'] == 'tools/call':
                with lock: events.append({'kind':'creation_response', 'time':time.monotonic()})
            self.send_response(response.status)
            for key,value in response.getheaders():
                if key.lower() not in ['connection','content-length','transfer-encoding']: self.send_header(key,value)
            self.send_header('Content-Length',str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()
            if task_mode and request['method'] == 'tasks/get':
                with lock: events.append({'kind':'task_read_response', 'time':time.monotonic()})
        finally: connection.close()

def run_cli(command, label):
    arguments = [binary] + command + ['--http-url',resource, '--oauth-client-id','cli-native', '--oauth-issuer',issuer,
        '--oauth-scope','tools:read', '--timeout','30']
    env = dict(os.environ, SSL_CERT_FILE=str(root/'ca.pem'), SSL_CERT_DIR=str(root/'empty-roots'))
    if mode == 'no_terminal':
        result = subprocess.run(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, start_new_session=True, timeout=10)
        assert result.returncode != 0 and b'controlling terminal' in result.stdout + result.stderr
        assert events == [], 'no-terminal refusal made network effects'
        return
    master, slave = pty.openpty()
    settings = termios.tcgetattr(slave)
    settings[3] |= termios.ICANON | termios.ECHO | termios.ISIG
    termios.tcsetattr(slave, termios.TCSANOW, settings)
    child = None
    terminal = bytearray()
    approved = opened = interrupted = False
    authorization = None
    try:
        child = subprocess.Popen([sys.executable, str(pathlib.Path(__file__).resolve()), 'terminal'] + arguments,
            stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
        os.close(slave)
        slave = None
        os.set_blocking(master, False)
        deadline = time.monotonic() + 40
        while child.poll() is None:
            assert time.monotonic() < deadline, 'CLI did not settle within the harness deadline'
            if mode == 'task_interrupt' and not interrupted:
                with lock: observed_read = any(row['kind'] == 'task_read_response' for row in events)
                if observed_read:
                    interrupted = True
                    os.kill(child.pid, signal.SIGINT)
            readable, _, _ = select.select([master], [], [], 0.03)
            if readable:
                try: terminal.extend(os.read(master, 8192))
                except OSError as error:
                    if error.errno != errno.EIO: raise
                assert len(terminal) < 128 * 1024
            if not approved and b'oauth-authorize> ' in terminal:
                approved = True
                os.write(master, b'no\n' if mode == 'decline' else b'yes\n')
            if not opened:
                lines = terminal.decode().splitlines()
                urls = [line.strip() for line in lines if line.startswith('https://')]
                if urls:
                    assert approved and len(urls) == 1
                    authorization, opened = urls[0], True
                    context = ssl.create_default_context(cafile=str(root/'ca.pem'))
                    try:
                        request = urllib.request.Request(authorization, headers={
                            'User-Agent':'fastmcp_rust-test (+https://github.com/Dicklesworthstone/fastmcp_rust)'})
                        with urllib.request.urlopen(request, context=context, timeout=10) as response:
                            assert response.status == 200 and mode != 'wrong_issuer'
                    except urllib.error.HTTPError as error:
                        assert mode == 'wrong_issuer' and error.code == 400
        stdout, stderr = child.communicate(timeout=2)
        (root / (label + '.stdout')).write_bytes(stdout)
        (root / (label + '.stderr')).write_bytes(stderr)
        # Authorization URL, state, verifier and all tokens belong to neither
        # diagnostic channel. The URL appears only on the selected terminal.
        for private in private_values:
            assert private.encode() not in stdout + stderr
        assert b'code_challenge=' not in stdout + stderr
        assert not peer_errors, peer_errors
        documents = ([json.loads(line) for line in stdout.splitlines()]
            if task_mode and mode != 'task_core' else [json.loads(stdout)])
        assert documents, (stdout, stderr)
        document = documents[0]
        if task_mode and mode != 'task_core':
            assert document['resultType'] == 'task' and document['taskId'], document
            if mode == 'task_receipt':
                assert child.returncode == 0 and len(documents) == 1, (stdout, stderr)
            else:
                assert len(documents) == 2, (stdout, stderr)
                latest = documents[1]
                assert latest['taskId'] == document['taskId']
                assert latest['createdAt'] == document['createdAt']
                if mode in ['task_wait','task_tool_error']:
                    assert latest['status'] == 'completed', latest
                    assert latest['result'].get('isError', False) == (mode == 'task_tool_error'), latest
                    assert latest['result']['content'][0]['text'] == 'oauth-task', latest
                elif mode == 'task_input':
                    assert latest['status'] == 'input_required' and latest['inputRequests'], latest
                else:
                    assert latest['status'] == 'working', latest
                assert (child.returncode == 0) == (mode == 'task_wait'), (stdout, stderr)
        elif mode in ['positive','task_core']:
            assert len(documents) == 1, (stdout, stderr)
            assert child.returncode == 0, (stdout, stderr)
            if command[0] == 'inspect':
                assert any(tool['name'] == 'echo' for tool in document['tools'])
                assert any(item['uri'] == 'test://status' for item in document['resources'])
                assert any(prompt['name'] == 'greeting' for prompt in document['prompts'])
            else:
                assert document['resultType'] == 'complete', document
                if mode == 'task_core':
                    assert document['content'][0]['text'] == 'oauth-task', document
        else:
            assert child.returncode != 0 and document['success'] is False, (stdout, stderr)
        if authorization:
            redirect = urllib.parse.urlsplit(urllib.parse.parse_qs(urllib.parse.urlsplit(authorization).query)['redirect_uri'][0])
            try:
                probe = socket.create_connection((redirect.hostname, redirect.port), timeout=0.2)
            except OSError: pass
            else:
                probe.close()
                raise AssertionError('callback listener survived command completion')
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=2)
        os.close(master)
        if slave is not None: os.close(slave)

try:
    deadline = time.monotonic() + 15
    while not (root/'backend.ready').exists():
        assert backend.poll() is None and time.monotonic() < deadline, 'framework MCP server did not start'
        time.sleep(0.02)
    backend_url = urllib.parse.urlsplit((root/'backend.ready').read_text().strip())
    server = http.server.ThreadingHTTPServer(('127.0.0.1',0), Peer)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(root/'leaf.pem'), str(root/'leaf.key'))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    issuer = 'https://127.0.0.1:%d' % server.server_port
    resource = issuer + '/mcp'
    threading.Thread(target=server.serve_forever, daemon=True).start()
    commands = [(['inspect','--format','json'], 'inspect'),
        (['call','echo','--arguments','{"message":"oauth-reviewed"}','--json'], 'call'),
        (['read','test://status','--json'], 'read'),
        (['prompt','greeting','--arguments','{"name":"Ada"}','--json'], 'prompt')]
    if mode != 'positive': commands = [commands[1]]
    if task_mode:
        tool = 'echo' if mode == 'task_core' else 'background_with_input' if mode == 'task_input' else 'background'
        arguments = {'message':'oauth-task'}
        if tool == 'background':
            arguments.update(is_error=mode == 'task_tool_error', delay_ms=3500 if mode == 'task_wait' else 250 if mode == 'task_tool_error' else 10000)
        commands = [(['call',tool,'--arguments',json.dumps(arguments),'--json',
            '--accept-task' if mode == 'task_receipt' else '--wait'], 'task')]
    for command, label in commands: run_cli(command, label)
    with lock: rows = list(events)
    tokens = [row for row in rows if row['kind'] == 'token']
    calls = [row for row in rows if row['kind'] == 'mcp']
    if task_mode:
        assert sum(row['grant'] == 'authorization_code' for row in tokens) == 1
        assert sum(row['grant'] == 'refresh_token' for row in tokens) == (1 if mode == 'task_wait' else 0)
        assert sum(row['method'] == 'tools/call' for row in calls) == 1, 'Task creation replayed'
        assert all(row['method'] not in ['tasks/update','tasks/cancel'] for row in calls), 'observation changed remote work'
        reads = [row for row in calls if row['method'] == 'tasks/get']
        if mode in ['task_receipt','task_core','task_expired']:
            assert reads == [], 'receipt/core/expired result caused an unauthorized read'
        else:
            assert reads, 'Task wait did not observe authoritative state'
            creating = next(row for row in rows if row['kind'] == 'creation_response')
            assert reads[0]['time'] - creating['time'] >= 0.09, 'creation pollIntervalMs was ignored'
        if mode in ['task_poll_unauthorized','task_changed_identity']:
            assert len(reads) == 1, 'failed Task read was retried'
        if mode == 'task_wait':
            assert any(row['generation'] == 2 for row in reads), 'Task read did not use renewed credential'
    elif mode == 'positive':
        assert sum(row['grant'] == 'authorization_code' for row in tokens) == 4
        assert sum(row['grant'] == 'refresh_token' for row in tokens) == 1
        for method in ['tools/call','resources/read','prompts/get']:
            assert sum(row['method'] == method for row in calls) == 1, 'application action replayed'
        assert any(row['method'] == 'resources/list' and row['generation'] == 2 for row in calls), 'catalog did not use renewed grant'
    elif mode in ['wrong_issuer','decline','no_terminal']:
        assert tokens == [] and calls == [], 'refused authorization changed credentials or dispatched MCP'
        if mode == 'decline': assert all(row.get('path') != '/authorize' for row in rows)
    else:
        assert len(tokens) == 1 and tokens[0]['grant'] == 'authorization_code'
        assert sum(row['method'] == 'tools/call' for row in calls) == 1
    (root/'events.json').write_text(json.dumps(rows))
    print(json.dumps({'mode':mode, 'verified':True, 'tokens':len(tokens), 'mcp_requests':len(calls)}))
finally:
    if server is not None:
        server.shutdown()
        server.server_close()
    if backend.poll() is None:
        os.killpg(backend.pid, signal.SIGKILL)
    backend.wait(timeout=3)
"#;
