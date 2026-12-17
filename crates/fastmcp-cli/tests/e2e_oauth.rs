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
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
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
    assert!(
        output.status.success(),
        "OAuth {mode} observations at {}: {}",
        directory.display(),
        String::from_utf8_lossy(&output.stderr)
    );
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

#[test]
fn cli_oauth_interactive_core_rounds_preserve_identity_answers_and_grant() {
    run("mrtr_positive");
}

#[test]
fn cli_oauth_interactive_cancel_and_unrequested_answer_send_no_continuation() {
    run("mrtr_cancel");
    run("mrtr_wrong_input");
}

#[test]
fn cli_oauth_interactive_unauthorized_continuation_is_not_refreshed_or_replayed() {
    run("mrtr_unauthorized");
}

#[test]
fn cli_oauth_interactive_review_obeys_original_grant_and_command_deadline() {
    run("mrtr_expired");
    run("mrtr_deadline");
}

#[test]
fn cli_oauth_interactive_admission_rejects_unsafe_or_detached_continuations() {
    run("mrtr_url");
    run("mrtr_manual_only");
    run("mrtr_saved");
    run("mrtr_no_terminal");
}

#[test]
fn cli_oauth_core_watch_streams_selected_events_and_correlated_completion() {
    run("core_watch_positive");
    run("core_watch_complete");
}

#[test]
fn cli_oauth_core_watch_reconnects_only_when_explicitly_requested() {
    run("core_watch_reconnect");
    run("core_watch_no_reconnect");
}

#[test]
fn cli_oauth_core_watch_does_not_retry_authentication_or_filter_failures() {
    run("core_watch_unauthorized");
    run("core_watch_unrequested");
    run("core_watch_wrong_ack");
}

#[test]
fn cli_oauth_core_watch_retains_original_grant_deadline_and_terminal_admission() {
    run("core_watch_expired");
    run("core_watch_deadline");
    run("core_watch_no_terminal");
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

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_controls_query_and_cancel_an_accepted_receipt() {
    run("task_controls_get_cancel");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_file_update_resumes_work_and_refuses_unrequested_answers() {
    run("task_controls_update_file");
    run("task_controls_wrong_input");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_interactive_update_submits_once_or_cancels_without_update() {
    run("task_controls_update_interactive");
    run("task_controls_interactive_cancel");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_poll_watch_renews_without_recreating_work() {
    run("task_controls_watch_poll");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_live_watch_streams_and_reconciles_clean_reconnect() {
    run("task_controls_watch_live");
    run("task_controls_watch_reconnect");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_controls_never_retry_unauthorized_mutations() {
    run("task_controls_update_unauthorized");
    run("task_controls_cancel_unauthorized");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_controls_refuse_input_files_and_missing_terminal_before_login() {
    run("task_controls_invalid_file");
    run("task_controls_no_terminal");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_task_live_watch_retains_input_required_until_command_deadline() {
    run("task_controls_input_watch_timeout");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_interactive_task_wait_completes_and_deduplicates_accepted_input() {
    run("task_interactive_positive");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_interactive_mrtr_can_create_and_complete_a_task_on_one_login() {
    run("task_interactive_mrtr");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_interactive_creation_receipts_and_terminal_tasks_stop_without_observation() {
    run("task_interactive_receipt");
    run("task_interactive_terminal");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_interactive_task_cancel_preserves_receipt_without_remote_mutation() {
    run("task_interactive_cancel");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_interactive_task_admits_original_identity_and_retention_before_review() {
    run("task_interactive_changed_identity");
    run("task_interactive_expired_task");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_interactive_task_update_refusal_or_lost_ack_is_never_replayed() {
    run("task_interactive_update_unauthorized");
    run("task_interactive_lost_ack");
}

#[cfg(feature = "tasks")]
#[test]
fn cli_oauth_interactive_task_review_retains_credential_and_command_deadlines() {
    run("task_interactive_expired_grant");
    run("task_interactive_deadline");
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
control_mode = mode.startswith('task_controls_')
interactive_task_mode = mode.startswith('task_interactive_')
task_creation_mrtr = mode in ['task_interactive_mrtr','task_interactive_receipt']
interactive_task_input = None
interactive_task_stale_sent = False
interactive_task_initial = []
mrtr_mode = mode.startswith('mrtr_')
core_watch_mode = mode.startswith('core_watch_')
MRTR_STATE = 'oauth-mrtr-state-canary-' + secrets.token_urlsafe(18)
mrtr_requests = []
backend = subprocess.Popen([fixture, '--http-tasks-ready' if task_mode else '--http-ready', str(root / 'backend.ready')],
    stdout=(root / 'backend.stdout').open('wb'), stderr=(root / 'backend.stderr').open('wb'), start_new_session=True)
server = None
events, private_values, codes = [], [MRTR_STATE], {}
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

def mrtr_answer():
    return {'form':{'action':'accept','content':{'label':'reviewed'}},
        'roots':{'roots':[]}, 'sample':{'role':'assistant','model':'operator-supplied',
            'content':{'type':'text','text':'reviewed sample'}}}

def mrtr_response(request):
    # An independent live MCP peer checks the CLI's complete continuation
    # contract through the same real TLS, PKCE and controlling-terminal path.
    method, params = request['method'], request['params']
    assert method in ['tools/call','resources/read','prompts/get']
    previous = [row for row in mrtr_requests if row['method'] == method]
    capabilities = params['_meta']['io.modelcontextprotocol/clientCapabilities']
    assert set(capabilities) == {'roots','sampling','elicitation'}, capabilities
    assert set(capabilities['elicitation']) == {'form'}, capabilities
    assert params['_meta']['io.modelcontextprotocol/protocolVersion'] == '2026-07-28'
    assert all(row['id'] != request['id'] for row in previous), 'continuation reused a request ID'
    semantic = {key:value for key,value in params.items() if key not in ['_meta','requestState','inputResponses']}
    if previous:
        original = previous[0]['params']
        assert semantic == {key:value for key,value in original.items() if key != '_meta'}
        assert capabilities == original['_meta']['io.modelcontextprotocol/clientCapabilities']
        assert params['requestState'] == MRTR_STATE + method + str(len(previous))
        assert params['inputResponses'] == mrtr_answer(), params['inputResponses']
    else:
        assert 'requestState' not in params and 'inputResponses' not in params
    mrtr_requests.append(request)
    if mode == 'mrtr_unauthorized' and previous:
        return 401, {'error':'invalid_token'}
    if len(previous) < 2:
        return 200, {'jsonrpc':'2.0','id':request['id'],'result':{
            'resultType':'input_required','requestState':MRTR_STATE + method + str(len(previous) + 1),
            'ttlMs':-1,'cacheScope':'private','inputRequests':{
                'form':{'method':'elicitation/create','params':{'message':'Review the label for this operation.',
                    'requestedSchema':{'type':'object','properties':{'label':{'type':'string','minLength':2}},'required':['label']}}},
                'roots':{'method':'roots/list'},
                'sample':{'method':'sampling/createMessage','params':{
                    'messages':[{'role':'user','content':{'type':'text','text':'Supply a reviewed reply'}}],'maxTokens':16}}}}}
    result = {'resultType':'complete','ttlMs':0,'cacheScope':'private'}
    if method == 'tools/call':
        result.update(content=[{'type':'text','text':'oauth interactive completed'}], isError=False)
    elif method == 'resources/read':
        result['contents'] = [{'uri':'test://status','mimeType':'text/plain','text':'oauth interactive completed'}]
    else:
        result['messages'] = [{'role':'assistant','content':{'type':'text','text':'oauth interactive completed'}}]
    return 200, {'jsonrpc':'2.0','id':request['id'],'result':result}

CORE_FILTER = {'toolsListChanged':True,'resourcesListChanged':True,'promptsListChanged':True,
    'resourceSubscriptions':['test://status']}
SUBSCRIPTION_META = 'io.modelcontextprotocol/subscriptionId'

def core_notification(method, request_id, uri=None):
    params = {'_meta':{SUBSCRIPTION_META:request_id}}
    if uri is not None: params['uri'] = uri
    return {'jsonrpc':'2.0','method':method,'params':params}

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
    def core_watch(self, request):
        selected = request['params']['notifications']
        assert selected == CORE_FILTER, selected
        assert self.headers.get('Last-Event-ID') is None, 'modern watch requested replay'
        with lock:
            prior = [row for row in events if row['kind'] == 'core_listen']
            assert all(row['id'] != request['id'] for row in prior), 'reconnect reused the listen ID'
            events.append({'kind':'core_listen','id':request['id'],'time':time.monotonic()})
        if mode == 'core_watch_unauthorized':
            return self.respond(401, {'error':'invalid_token'})
        accepted = dict(selected)
        if mode == 'core_watch_wrong_ack':
            accepted['resourceSubscriptions'] = ['test://unrequested']
        frames = [{'jsonrpc':'2.0','method':'notifications/subscriptions/acknowledged',
            'params':{'_meta':{SUBSCRIPTION_META:request['id']},'notifications':accepted}}]
        if mode == 'core_watch_complete':
            frames.append({'jsonrpc':'2.0','id':request['id'],
                'result':{'resultType':'complete','_meta':{SUBSCRIPTION_META:request['id']}}})
        elif mode == 'core_watch_unrequested':
            frames.append(core_notification('notifications/resources/updated', request['id'], 'test://unrequested'))
        elif mode not in ['core_watch_expired','core_watch_deadline','core_watch_wrong_ack']:
            if not prior:
                frames.append(core_notification('notifications/resources/updated', request['id'], 'test://status'))
            if mode not in ['core_watch_reconnect','core_watch_no_reconnect'] or prior:
                frames.extend(core_notification(method, request['id']) for method in [
                    'notifications/tools/list_changed','notifications/resources/list_changed','notifications/prompts/list_changed'])
        payload = ''.join('data: ' + json.dumps(frame) + '\n\n' for frame in frames).encode()
        self.send_response(200)
        self.send_header('Content-Type','text/event-stream')
        if mode in ['core_watch_expired','core_watch_deadline']:
            self.send_header('Transfer-Encoding','chunked')
            self.end_headers()
            self.wfile.write(('%x\r\n' % len(payload)).encode() + payload + b'\r\n')
            self.wfile.flush()
            # Keep a real body open while the original grant or command budget
            # expires. The client must close it without a refresh or replacement.
            self.connection.settimeout(15)
            try: closed = self.connection.recv(1) == b''
            except (ConnectionResetError, ssl.SSLEOFError): closed = True
            assert closed, 'quiet watch was not closed'
            self.close_connection = True
            with lock: events.append({'kind':'core_watch_closed'})
            return
        self.send_header('Content-Length',str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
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
        global interactive_task_input, interactive_task_stale_sent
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
                renew_during_watch = mode == 'task_controls_watch_poll' and login_count == 2 and grant == 'authorization_code'
                lifetime = 6 if (mode in ['positive','task_wait','mrtr_expired','core_watch_expired','task_interactive_expired_grant'] and token_generation == 1) or renew_during_watch else 3600
                value = {'access_token':access, 'refresh_token':refresh, 'token_type':'Bearer', 'expires_in':lifetime, 'scope':'tools:read'}
            return self.respond(200, value)
        assert self.path == '/mcp'
        request = json.loads(body)
        authorized = access is not None and self.headers.get('Authorization') == 'Bearer ' + access
        with lock: events.append({'kind':'mcp', 'method':request['method'], 'authorized':authorized,
            'generation':token_generation, 'time':time.monotonic(),
            'task_id':(request.get('params') or {}).get('taskId')})
        assert authorized, 'resource-bound bearer'
        if core_watch_mode and request['method'] == 'subscriptions/listen':
            return self.core_watch(request)
        if mrtr_mode and request['method'] in ['tools/call','resources/read','prompts/get']:
            status, value = mrtr_response(request)
            return self.respond(status, value)
        if task_creation_mrtr and request['method'] == 'tools/call':
            params = request['params']
            capabilities = params['_meta']['io.modelcontextprotocol/clientCapabilities']
            assert 'roots' in capabilities
            assert 'io.modelcontextprotocol/tasks' in capabilities.get('extensions', {}), 'MRTR lost Tasks negotiation'
            if not interactive_task_initial:
                assert 'inputResponses' not in params and 'requestState' not in params
                interactive_task_initial.append(request)
                return self.respond(200, {'jsonrpc':'2.0','id':request['id'],'result':{
                    'resultType':'input_required','requestState':MRTR_STATE,
                    'ttlMs':-1,'cacheScope':'private',
                    'inputRequests':{'initial':{'method':'roots/list'}}}})
            assert len(interactive_task_initial) == 1, 'creating action was replayed'
            first = interactive_task_initial[0]
            assert request['id'] != first['id']
            assert params['requestState'] == MRTR_STATE
            assert params['inputResponses'] == {'initial':{'roots':[]}}
            assert {key:value for key,value in params.items() if key not in ['requestState','inputResponses']} == first['params']
            interactive_task_initial.append(request)
            # The independent TLS peer owns the MRTR round; the framework
            # backend then executes the original tool once to create real work.
            forwarded = json.loads(json.dumps(request))
            forwarded['params'].pop('requestState')
            forwarded['params'].pop('inputResponses')
            body = json.dumps(forwarded).encode()
        if mode == 'unauthorized' and request['method'] == 'tools/call':
            return self.respond(401, {'error':'invalid_token'})
        if mode == 'task_poll_unauthorized' and request['method'] == 'tasks/get':
            return self.respond(401, {'error':'invalid_token'})
        if ((mode in ['task_controls_update_unauthorized','task_interactive_update_unauthorized'] and request['method'] == 'tasks/update')
            or (mode == 'task_controls_cancel_unauthorized' and request['method'] == 'tasks/cancel')):
            return self.respond(401, {'error':'invalid_token'})
        if mode == 'task_controls_watch_reconnect' and request['method'] == 'subscriptions/listen':
            with lock: listens = sum(row.get('method') == 'subscriptions/listen' for row in events)
            if listens == 1:
                subscription = 'io.modelcontextprotocol/subscriptionId'
                # Controlled clean termination at the TLS proxy; later listens
                # stream the actual framework server's Task notifications.
                frames = [
                    {'jsonrpc':'2.0', 'method':'notifications/subscriptions/acknowledged',
                        'params':{'_meta':{subscription:request['id']},
                            'notifications':request['params']['notifications']}},
                    {'jsonrpc':'2.0', 'id':request['id'],
                        'result':{'resultType':'complete', '_meta':{subscription:request['id']}}},
                ]
                payload = ''.join('data: ' + json.dumps(frame) + '\n\n' for frame in frames).encode()
                self.send_response(200)
                self.send_header('Content-Type','text/event-stream')
                self.send_header('Content-Length',str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                self.wfile.flush()
                return
        if mode == 'positive' and request['method'] == 'tools/list' and not delayed:
            delayed = True
            time.sleep(3.2)
        connection = http.client.HTTPConnection(backend_url.hostname, backend_url.port, timeout=15)
        try:
            headers = {key:value for key,value in self.headers.items() if key.lower() not in ['host','connection','authorization']}
            if task_creation_mrtr and request['method'] == 'tools/call':
                headers = {key:value for key,value in headers.items() if key.lower() != 'content-length'}
                headers['Content-Length'] = str(len(body))
            connection.request('POST', '/mcp', body, headers)
            response = connection.getresponse()
            if request['method'] == 'subscriptions/listen' and response.status == 200:
                assert response.getheader('Content-Type').startswith('text/event-stream')
                self.send_response(response.status)
                for key,value in response.getheaders():
                    if key.lower() not in ['connection','content-length','transfer-encoding']:
                        self.send_header(key,value)
                self.send_header('Transfer-Encoding','chunked')
                self.end_headers()
                try:
                    while True:
                        chunk = response.read1(16 * 1024)
                        if not chunk:
                            self.wfile.write(b'0\r\n\r\n')
                            self.wfile.flush()
                            return
                        self.wfile.write(('%x\r\n' % len(chunk)).encode() + chunk + b'\r\n')
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    # Observer stop/cancellation closes only its stream.
                    return
            payload = response.read(8 * 1024 * 1024 + 1)
            assert len(payload) <= 8 * 1024 * 1024
            if mode == 'task_controls_watch_poll' and request['method'] == 'tasks/get' and not delayed:
                assert json.loads(payload)['result']['status'] == 'working', 'poll fixture completed before observation'
                delayed = True
                # Capture a real Working snapshot, then let its credential
                # cross the proactive refresh threshold before the next poll.
                time.sleep(3.2)
            if mode == 'task_controls_watch_reconnect' and request['method'] == 'tasks/get':
                document = json.loads(payload)
                document['result'].pop('pollIntervalMs', None)
                payload = json.dumps(document).encode()
            if interactive_task_mode and request['method'] == 'tasks/update':
                assert response.status == 200, payload
                assert request['params']['inputResponses'] == {'roots':{'roots':[]}}
                with lock: events.append({'kind':'interactive_update_committed'})
                if mode == 'task_interactive_lost_ack':
                    # The real supervisor accepted the update, but the client
                    # receives no acknowledgement and must not submit it again.
                    self.close_connection = True
                    try: self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError: pass
                    self.connection.close()
                    return
            if interactive_task_mode and request['method'] == 'tasks/get':
                document = json.loads(payload)
                if document['result']['status'] == 'input_required' and interactive_task_input is None:
                    interactive_task_input = json.loads(json.dumps(document['result']))
                with lock:
                    updated = any(row['kind'] == 'interactive_update_committed' for row in events)
                if mode in ['task_interactive_positive','task_interactive_mrtr'] and updated and not interactive_task_stale_sent:
                    assert interactive_task_input is not None
                    document['result'] = json.loads(json.dumps(interactive_task_input))
                    interactive_task_stale_sent = True
                    payload = json.dumps(document).encode()
            if mode in ['task_changed_identity','task_interactive_changed_identity'] and request['method'] == 'tasks/get':
                document = json.loads(payload)
                document['result']['createdAt'] = '2099-01-01T00:00:00Z'
                payload = json.dumps(document).encode()
            if mode in ['task_expired','task_interactive_expired_task'] and request['method'] == 'tools/call':
                document = json.loads(payload)
                document['result']['createdAt'] = '2020-01-01T00:00:00Z'
                document['result']['ttlMs'] = 1
                payload = json.dumps(document).encode()
            if mode == 'task_interactive_terminal' and request['method'] == 'tools/call':
                # This independent TLS peer returns an already settled Task.
                # Its expired retention must not start another observation.
                document = json.loads(payload)
                settled = document['result']
                settled.update(status='completed', createdAt='2020-01-01T00:00:00Z',
                    lastUpdatedAt='2020-01-01T00:00:00Z', ttlMs=1,
                    result={'content':[{'type':'text','text':'completed at creation'}],'isError':False})
                settled.pop('inputRequests', None)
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

def run_cli(command, label, timeout=30):
    arguments = [binary] + command + ['--http-url',resource, '--oauth-client-id','cli-native', '--oauth-issuer',issuer,
        '--oauth-scope','tools:read', '--timeout',str(timeout)]
    env = dict(os.environ, SSL_CERT_FILE=str(root/'ca.pem'), SSL_CERT_DIR=str(root/'empty-roots'))
    if mode in ['no_terminal','task_controls_no_terminal','mrtr_no_terminal','core_watch_no_terminal']:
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
    inert = lambda text: text.replace('/', '\\/').encode()
    approved = opened = interrupted = answered = False
    mrtr_reviewed = 0
    task_reviewed = 0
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
                if core_watch_mode:
                    assert inert('subscriptions/listen') in terminal and inert('test://status') in terminal
                approved = True
                os.write(master, b'no\n' if mode == 'decline' else b'yes\n')
            if mrtr_mode and terminal.count(b'inputResponses> ') > mrtr_reviewed:
                mrtr_reviewed += 1
                assert inert(resource) in terminal and inert(issuer) in terminal
                method = {'call':'tools/call','read':'resources/read','prompt':'prompts/get'}[command[0]]
                assert inert(method) in terminal and inert(command[1]) in terminal
                assert MRTR_STATE.encode() not in terminal and inert(MRTR_STATE) not in terminal, 'opaque continuation state was displayed'
                if mode not in ['mrtr_expired','mrtr_deadline']:
                    if mode == 'mrtr_cancel' or (mode == 'mrtr_wrong_input' and mrtr_reviewed > 1):
                        answer = b'/cancel\n'
                    elif mode == 'mrtr_wrong_input':
                        answer = b'{"unrequested":{"roots":[]}}\n'
                    else:
                        answer = (json.dumps(mrtr_answer()) + '\n').encode()
                    os.write(master, answer)
            if interactive_task_mode and terminal.count(b'inputResponses> ') > task_reviewed:
                task_reviewed += 1
                assert inert(resource) in terminal and inert(issuer) in terminal
                assert inert('tools/call') in terminal and inert('background_with_input') in terminal
                assert MRTR_STATE.encode() not in terminal and inert(MRTR_STATE) not in terminal, 'opaque initial state crossed the review boundary'
                if mode not in ['task_interactive_expired_grant','task_interactive_deadline']:
                    if mode == 'task_interactive_cancel':
                        answer = b'/cancel\n'
                    else:
                        key = 'initial' if task_creation_mrtr and task_reviewed == 1 else 'input'
                        answer = (json.dumps({key:{'roots':[]}}) + '\n').encode()
                    os.write(master, answer)
            if control_mode and not answered and b'inputResponses> ' in terminal:
                assert command[:2] == ['tasks','update'] and command[2].encode() in terminal
                answered = True
                answer = b'/cancel\n' if mode == 'task_controls_interactive_cancel' else b'{"roots":{"roots":[]}}\n'
                os.write(master, answer)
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
            if (task_mode and mode != 'task_core') or core_watch_mode else [json.loads(stdout)])
        if core_watch_mode:
            success = mode in ['core_watch_positive','core_watch_complete','core_watch_reconnect']
            assert (child.returncode == 0) == success, (stdout, stderr)
            assert all(row['schema'] == 'fastmcp.cli.watch/v1' and row['protocolVersion'] == '2026-07-28' for row in documents)
            ended = [row for row in documents if row['event'] == 'ended']
            if success:
                assert len(ended) == 1 and documents[-1] == ended[0], documents
                assert documents[0]['event'] == 'acknowledged', documents
                assert documents[0]['data']['notifications'] == CORE_FILTER
                expected_count = 0 if mode == 'core_watch_complete' else 4
                assert ended[0]['data'] == {'reason':'complete' if mode == 'core_watch_complete' else 'max_events','events':expected_count}, documents
                notifications = [row['data'] for row in documents if row['event'] == 'notification']
                assert len(notifications) == expected_count, documents
                if expected_count:
                    assert {row['method'] for row in notifications} == {
                        'notifications/resources/updated','notifications/tools/list_changed',
                        'notifications/resources/list_changed','notifications/prompts/list_changed'}
                    updated = next(row for row in notifications if row['method'] == 'notifications/resources/updated')
                    assert updated['params']['uri'] == 'test://status'
            else:
                assert not ended, 'incomplete watch reported success'
                assert stderr, 'failed watch lost its diagnostic'
                if mode in ['core_watch_unauthorized','core_watch_wrong_ack']:
                    assert documents == [], documents
                elif mode == 'core_watch_no_reconnect':
                    assert [row['event'] for row in documents] == ['acknowledged','notification'], documents
                else:
                    assert [row['event'] for row in documents] == ['acknowledged'], documents
            gaps = [row for row in documents if row['event'] == 'observation-gap']
            recovered = [row for row in documents if row['event'] == 'recovered']
            assert len(gaps) == len(recovered) == (1 if mode == 'core_watch_reconnect' else 0), documents
            if gaps:
                assert gaps[0]['data']['resyncRequired'] is True and recovered[0]['data']['resyncRequired'] is True
                assert gaps[0]['data']['reconnectionAttempt'] == recovered[0]['data']['reconnectionAttempt'] == 1
                assert gaps[0]['data']['previousRequestId'] == recovered[0]['data']['previousRequestId']
                assert recovered[0]['data']['requestId'] != recovered[0]['data']['previousRequestId']
                assert recovered[0]['data']['notifications'] == CORE_FILTER
            document = documents[0] if documents else None
        elif control_mode:
            failure = label == 'control' and mode in [
                'task_controls_wrong_input','task_controls_interactive_cancel',
                'task_controls_update_unauthorized','task_controls_cancel_unauthorized',
                'task_controls_invalid_file','task_controls_input_watch_timeout',
            ]
            assert (child.returncode != 0) == failure, (stdout, stderr)
            if failure:
                if mode == 'task_controls_input_watch_timeout':
                    assert documents and all(row['event'] != 'watch-ended' for row in documents), documents
                else:
                    assert documents == [], (stdout, stderr)
            elif command[0] == 'call':
                assert len(documents) == 1 and documents[0]['resultType'] == 'task', documents
                assert documents[0]['taskId'], documents
            else:
                assert documents, (stdout, stderr)
                assert all(row['protocolVersion'] == '2026-07-28' for row in documents), documents
            if label == 'control' and mode in ['task_controls_update_interactive','task_controls_interactive_cancel']:
                assert answered, 'Task input was not reviewed on the selected terminal'
            document = documents[0] if documents else None
        else:
            assert documents, (stdout, stderr)
            document = documents[0]
        if control_mode or core_watch_mode:
            pass
        elif mrtr_mode:
            if mode == 'mrtr_positive':
                assert child.returncode == 0 and document['resultType'] == 'complete', (stdout, stderr)
                assert mrtr_reviewed == 2, 'each round must receive fresh terminal review'
                if command[0] == 'call':
                    assert document['content'][0]['text'] == 'oauth interactive completed', document
                elif command[0] == 'read':
                    assert document['contents'][0]['text'] == 'oauth interactive completed', document
                else:
                    assert document['messages'][0]['content']['text'] == 'oauth interactive completed', document
            else:
                assert child.returncode != 0 and document['success'] is False, (stdout, stderr)
                expected_reviews = 0 if mode in ['mrtr_url','mrtr_manual_only','mrtr_saved'] else 2 if mode == 'mrtr_wrong_input' else 1
                assert mrtr_reviewed == expected_reviews, (mrtr_reviewed, stdout, stderr)
        elif mode in ['task_interactive_receipt','task_interactive_terminal']:
            assert child.returncode == 0 and len(documents) == 1, (stdout, stderr)
            assert document['resultType'] == 'task' and document['taskId']
            if mode == 'task_interactive_receipt':
                assert document['status'] in ['working','input_required']
                assert task_reviewed == 1, 'receipt mode did not resolve only the initial MRTR'
            else:
                assert document['status'] == 'completed'
                assert document['result']['content'][0]['text'] == 'completed at creation'
                assert task_reviewed == 0, 'terminal creation requested input'
        elif interactive_task_mode:
            success = mode in ['task_interactive_positive','task_interactive_mrtr']
            assert (child.returncode == 0) == success, (stdout, stderr)
            assert len(documents) == 2, (stdout, stderr)
            created, latest = documents
            assert created['resultType'] == 'task' and created['taskId']
            assert latest['taskId'] == created['taskId']
            assert latest['createdAt'] == created['createdAt'], 'replacement identity escaped managed custody'
            if success:
                assert latest['status'] == 'completed', latest
                assert not latest['result'].get('isError', False)
                assert json.loads(latest['result']['content'][0]['text']) == {'roots':{'roots':[]}}
                assert interactive_task_stale_sent, 'fixture did not exercise stale answered input'
            else:
                assert latest['status'] in ['working','input_required'], latest
                assert stderr, 'interrupted interactive Task lost its diagnostic'
            expected_reviews = (0 if mode in ['task_interactive_changed_identity','task_interactive_expired_task']
                else 2 if mode == 'task_interactive_mrtr' else 1)
            assert task_reviewed == expected_reviews, 'Task input was omitted or reviewed again after acknowledgement'
        elif task_mode and mode != 'task_core':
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
        return documents
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=2)
        os.close(master)
        if slave is not None: os.close(slave)

def run_task_controls():
    if mode == 'task_controls_no_terminal':
        run_cli(['tasks','get','unopened-task','--json'], 'control')
        return None, 0
    if mode == 'task_controls_invalid_file':
        path = root / 'answers.json'
        path.write_text('{"roots":{"roots":[]},"roots":{"roots":[]}}')
        run_cli(['tasks','update','unopened-task','--input-file',str(path),'--json'], 'control')
        assert events == [], 'invalid input file acquired credentials or dispatched MCP'
        return None, 0

    input_work = mode in [
        'task_controls_update_file','task_controls_wrong_input',
        'task_controls_update_interactive','task_controls_interactive_cancel',
        'task_controls_update_unauthorized','task_controls_input_watch_timeout',
    ]
    tool = 'background_with_input' if input_work else 'background'
    arguments = {'message':'oauth-task-controls'}
    if not input_work:
        arguments.update(is_error=False, delay_ms=5000 if 'watch' in mode else 10000)
    receipt = run_cli(['call',tool,'--arguments',json.dumps(arguments),'--accept-task','--json'], 'create')[0]
    task_id = receipt['taskId']

    if mode in ['task_controls_get_cancel','task_controls_cancel_unauthorized']:
        if mode == 'task_controls_get_cancel':
            before = run_cli(['tasks','get',task_id,'--json'], 'before-cancel')
            assert len(before) == 1 and before[0]['event'] == 'snapshot'
            assert before[0]['data']['taskId'] == task_id
        ack = run_cli(['tasks','cancel',task_id,'--json'], 'control')
        if mode == 'task_controls_cancel_unauthorized':
            assert ack == []
            return task_id, 2
        assert len(ack) == 1 and ack[0]['event'] == 'cancellation-acknowledged'
        assert ack[0]['data']['resultType'] == 'complete' and 'status' not in ack[0]['data']
        after = run_cli(['tasks','get',task_id,'--json'], 'after-cancel')
        assert len(after) == 1 and after[0]['data']['taskId'] == task_id
        assert after[0]['data']['status'] in ['working','cancelled']
        return task_id, 4

    if input_work and mode != 'task_controls_input_watch_timeout':
        interactive = mode in ['task_controls_update_interactive','task_controls_interactive_cancel']
        command = ['tasks','update',task_id,'--json']
        if interactive:
            command.append('--interactive')
        else:
            path = root / 'answers.json'
            key = 'unrequested' if mode == 'task_controls_wrong_input' else 'roots'
            path.write_text(json.dumps({key:{'roots':[]}}))
            command += ['--input-file',str(path)]
        ack = run_cli(command, 'control')
        if mode in ['task_controls_wrong_input','task_controls_interactive_cancel','task_controls_update_unauthorized']:
            assert ack == []
            return task_id, 2
        assert len(ack) == 1 and ack[0]['event'] == 'update-acknowledged'
        assert ack[0]['data']['resultType'] == 'complete' and 'status' not in ack[0]['data']
        observed = run_cli(['tasks','watch',task_id,'--poll','--json'], 'observe-resumed')
        snapshots = [row['data'] for row in observed if row['event'] in ['snapshot','task-updated']]
        assert snapshots[-1]['status'] == 'completed', observed
        assert json.loads(snapshots[-1]['result']['content'][0]['text']) == {'roots':{'roots':[]}}, observed
        assert observed[-1]['event'] == 'watch-ended' and observed[-1]['data']['reason'] == 'task-terminal'
        return task_id, 3

    command = ['tasks','watch',task_id,'--json','--max-events','1']
    if mode == 'task_controls_watch_poll': command.append('--poll')
    observed = run_cli(command, 'control', timeout=4 if mode == 'task_controls_input_watch_timeout' else 30)
    snapshots = [row['data'] for row in observed if row['event'] in ['snapshot','task-updated']]
    assert snapshots and all(task['taskId'] == task_id for task in snapshots), observed
    if mode == 'task_controls_input_watch_timeout':
        assert snapshots[0]['status'] == 'input_required', observed
        assert any(row['event'] == 'watch-acknowledged' for row in observed), observed
        assert all(row['event'] != 'watch-ended' for row in observed), observed
    else:
        assert snapshots[-1]['status'] == 'completed', observed
        assert snapshots[-1]['result']['content'][0]['text'] == 'oauth-task-controls', observed
        assert observed[-1]['event'] == 'watch-ended' and observed[-1]['data']['reason'] == 'task-terminal'
        if mode != 'task_controls_watch_poll':
            assert any(row['event'] == 'watch-acknowledged' for row in observed), observed
        if mode == 'task_controls_watch_reconnect':
            assert any(row['event'] == 'watch-reconnected' and row['data']['attempt'] == 1 for row in observed), observed
    return task_id, 2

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
    if mode not in ['positive','mrtr_positive']: commands = [commands[1]]
    if core_watch_mode:
        command = ['watch','--tools','--resources','--prompts','--resource','test://status','--max-events','4','--json']
        if mode not in ['core_watch_positive','core_watch_complete','core_watch_no_reconnect']:
            command.extend(['--reconnect-attempts','2'])
        commands = [(command, 'watch')]
    if mrtr_mode:
        commands = commands[1:] if mode == 'mrtr_positive' else [commands[0]]
        for command, _ in commands:
            command.extend(['--input-capability','roots','--input-capability','sampling','--input-capability','elicitation-form'])
            if mode == 'mrtr_saved':
                command.extend(['--resume-result-file','must-not-be-opened.json','--input-responses-file','must-not-be-opened-answers.json'])
            elif mode != 'mrtr_manual_only':
                command.append('--interactive-input')
            if mode == 'mrtr_url':
                command.extend(['--input-capability','elicitation-url'])
    if control_mode:
        control_task_id, control_logins = run_task_controls()
        commands = []
    elif interactive_task_mode:
        commands = [(['call','background_with_input','--arguments','{"message":"oauth-task"}','--json',
            '--accept-task' if mode == 'task_interactive_receipt' else '--wait',
            '--interactive-input','--input-capability','roots'], 'interactive-task')]
    elif task_mode:
        tool = 'echo' if mode == 'task_core' else 'background_with_input' if mode == 'task_input' else 'background'
        arguments = {'message':'oauth-task'}
        if tool == 'background':
            arguments.update(is_error=mode == 'task_tool_error', delay_ms=3500 if mode == 'task_wait' else 250 if mode == 'task_tool_error' else 10000)
        commands = [(['call',tool,'--arguments',json.dumps(arguments),'--json',
            '--accept-task' if mode == 'task_receipt' else '--wait'], 'task')]
    for command, label in commands:
        run_cli(command, label, timeout=8 if mode in ['mrtr_deadline','core_watch_deadline','task_interactive_deadline'] else 30)
    if mode in ['core_watch_expired','core_watch_deadline']:
        settled = time.monotonic() + 2
        while True:
            with lock: closed = any(row['kind'] == 'core_watch_closed' for row in events)
            if closed: break
            assert time.monotonic() < settled, 'quiet watch response did not settle'
            time.sleep(0.01)
    with lock: rows = list(events)
    tokens = [row for row in rows if row['kind'] == 'token']
    calls = [row for row in rows if row['kind'] == 'mcp']
    if core_watch_mode:
        if mode == 'core_watch_no_terminal':
            assert rows == [], 'missing terminal performed authorization or MCP effects'
        else:
            assert len(tokens) == 1 and tokens[0]['grant'] == 'authorization_code', 'watch refreshed or repeated authorization'
            assert all(row['method'] in ['server/discover','subscriptions/listen'] for row in calls), 'watch fetched resources or sent an unrelated request'
            listens = [row for row in calls if row['method'] == 'subscriptions/listen']
            assert len(listens) == (2 if mode == 'core_watch_reconnect' else 1), 'watch retried an unapproved failure'
            assert all(row['generation'] == 1 for row in listens), 'recovery changed the original grant'
            if mode == 'core_watch_reconnect':
                streams = [row for row in rows if row['kind'] == 'core_listen']
                assert streams[0]['id'] != streams[1]['id']
                assert streams[1]['time'] - streams[0]['time'] >= 0.09, 'recovery skipped bounded backoff'
            if mode in ['core_watch_expired','core_watch_deadline']:
                assert any(row['kind'] == 'core_watch_closed' for row in rows), 'expired watch retained its response'
    elif control_mode:
        if control_logins == 0:
            assert tokens == [] and calls == [], 'pre-contact refusal performed authorization or MCP effects'
        else:
            assert sum(row['grant'] == 'authorization_code' for row in tokens) == control_logins
            assert sum(row['grant'] == 'refresh_token' for row in tokens) == (1 if mode == 'task_controls_watch_poll' else 0)
            assert sum(row['method'] == 'tools/call' for row in calls) == 1, 'creating action was replayed'
            assert all(row['task_id'] == control_task_id for row in calls if row['method'].startswith('tasks/'))
            updates = [row for row in calls if row['method'] == 'tasks/update']
            cancels = [row for row in calls if row['method'] == 'tasks/cancel']
            assert len(updates) == (1 if mode in ['task_controls_update_file','task_controls_update_interactive','task_controls_update_unauthorized'] else 0)
            assert len(cancels) == (1 if mode in ['task_controls_get_cancel','task_controls_cancel_unauthorized'] else 0)
            listens = [row for row in calls if row['method'] == 'subscriptions/listen']
            assert len(listens) == (2 if mode == 'task_controls_watch_reconnect' else 1 if mode in ['task_controls_watch_live','task_controls_input_watch_timeout'] else 0)
            reads = [row for row in calls if row['method'] == 'tasks/get']
            if mode == 'task_controls_cancel_unauthorized':
                assert reads == [], 'cancel performed an unrelated read'
            if mode == 'task_controls_watch_poll':
                assert any(row['generation'] == 3 for row in reads), 'poll watch did not renew its command grant'
            if mode == 'task_controls_watch_reconnect':
                assert len(reads) >= 4 and reads[3]['time'] - reads[2]['time'] >= 0.9, 'omitted pollIntervalMs caused an immediate reconnect read'
    elif interactive_task_mode:
        assert len(tokens) == 1 and tokens[0]['grant'] == 'authorization_code', 'interactive Task changed its login or active grant'
        creating = [row for row in calls if row['method'] == 'tools/call']
        assert len(creating) == (2 if task_creation_mrtr else 1), 'creating action was replayed'
        assert all(row['generation'] == 1 for row in calls)
        assert all(row['method'] != 'tasks/cancel' for row in calls), 'local observation cancellation changed remote work'
        updates = [row for row in calls if row['method'] == 'tasks/update']
        expect_update = mode in [
            'task_interactive_positive','task_interactive_mrtr',
            'task_interactive_update_unauthorized','task_interactive_lost_ack',
        ]
        assert len(updates) == int(expect_update), 'input update was duplicated or sent without review'
        reads = [row for row in calls if row['method'] == 'tasks/get']
        if mode in ['task_interactive_expired_task','task_interactive_receipt','task_interactive_terminal']:
            assert reads == [], 'receipt, terminal or expired creation authorized another read'
        else:
            assert reads, 'interactive Task never reconciled its original receipt'
            published = next(row for row in rows if row['kind'] == 'creation_response')
            assert reads[0]['time'] - published['time'] >= 0.09, 'creation poll minimum was bypassed'
            assert len({row['task_id'] for row in calls if row['method'].startswith('tasks/')}) == 1
        if mode == 'task_interactive_changed_identity':
            assert len(reads) == 1
        if mode == 'task_interactive_lost_ack':
            assert sum(row['kind'] == 'interactive_update_committed' for row in rows) == 1
    elif task_mode:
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
    elif mrtr_mode:
        precontact = mode in ['mrtr_url','mrtr_manual_only','mrtr_saved','mrtr_no_terminal']
        if precontact:
            assert rows == [], 'rejected interactive policy made network or credential effects'
        else:
            assert len(tokens) == (3 if mode == 'mrtr_positive' else 1), tokens
            assert all(row['grant'] == 'authorization_code' for row in tokens), 'MRTR refreshed an active grant'
            methods = ['tools/call','resources/read','prompts/get'] if mode == 'mrtr_positive' else ['tools/call']
            for method in methods:
                observed = [row for row in calls if row['method'] == method]
                expected = 3 if mode == 'mrtr_positive' else 2 if mode == 'mrtr_unauthorized' else 1
                assert len(observed) == expected, 'missing continuation, replay or unreviewed submission'
                assert len({row['generation'] for row in observed}) == 1, 'continuation changed the original grant'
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
