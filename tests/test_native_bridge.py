"""Execute the PHP bridge against a deliberately synthetic ITFlow installation.

This exercises the actual PHP signature, session, consent and identity logic.
It does not replace live compatibility tests with the installed ITFlow release.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import jwt
import pytest

pytestmark = pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI unavailable")

SECRET = "A" * 43
ISSUER = "https://mcp.example.com"
ITFLOW = "https://itflow.example.com"
KEY = "K" * 32
TX = "X" * 43


@pytest.fixture
def bridge(tmp_path):
    root = tmp_path / "itflow"
    (root / "agent").mkdir(parents=True)
    (root / "includes").mkdir()
    shutil.copyfile(Path(__file__).resolve().parents[1] / "itflow-bridge/mcp_oauth.php", root / "agent/mcp_oauth.php")
    cfg = tmp_path / "bridge.json"
    cfg.write_text(json.dumps({"issuer": ISSUER, "itflow_origin": ITFLOW, "client_id": "test-client",
                               "secret": SECRET}))
    cfg.chmod(0o400)
    (root / "config.php").write_text("""<?php
class FakeResult {
    public $num_rows;
    function __construct($found) {$this->num_rows = $found ? 1 : 0;}
    function fetch_assoc() {return ['user_id'=>1, 'user_password'=>'test-hash', 'user_token'=>'mfa-test', 'force_mfa'=>1];}
}
class FakeStatement {
    public $found = false;
    function bind_param($types, &$key, &$id) {$this->found = $types === 'si' && $key === str_repeat('K',32) && $id === 1;}
    function execute() {}
    function get_result() {return new FakeResult($this->found);}
    function close() {}
}
class FakeDatabase {
    function prepare($sql) {
        if (strpos($sql,'BINARY k.api_key_secret = BINARY ?') === false || strpos($sql,'u.user_status = 1') === false
            || strpos($sql,'u.user_id = ?') === false || strpos($sql,'k.api_key_expire > NOW()') === false) {throw new Exception('unsafe query');}
        return new FakeStatement();
    }
}
$mysqli = new FakeDatabase();
""")
    (root / "functions.php").write_text("""<?php
function serviceAccountsReady() {return true;}
function userSessionStamp($password_hash) {return hash('sha256', 'itflow-session|' . $password_hash);}
function managedRequestGuard($mode) {}
""")
    (root / "includes/inc_set_timezone.php").write_text("<?php\n")
    (root / "includes/check_login.php").write_text("""<?php
if (getenv('TEST_AGENT') !== 'active') {http_response_code(403); echo 'Native session rejected.'; exit;}
$_SESSION = ['logged'=>true, 'user_session_stamp'=>userSessionStamp('test-hash'), 'csrf_token'=>'expected-csrf'];
$session_user_id = 1;
$session_name = 'Test & Agent';
$session_user_config_force_mfa = 1;
$session_token = 'mfa-test';
""")
    # PHP CLI can validate the bridge without a running production installation.
    # Supply request globals via an environment fixture, not shell interpolation.
    (root / "harness.php").write_text("""<?php
$input = json_decode(getenv('TEST_INPUT'),true);
$_SERVER = array_merge($_SERVER,$input['server']);
$_GET = $input['get'];
$_POST = $input['post'];
register_shutdown_function(function(){fwrite(STDERR,'STATUS=' . (http_response_code() ?: 200));});
require __DIR__ . '/agent/mcp_oauth.php';
""")
    return root, cfg


def sign(purpose="authorize", **overrides):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": ITFLOW, "iat": now, "exp": now + 45, "purpose": purpose}
    if purpose == "authorize":
        claims.update(tx=TX, scopes=["itflow.read"], resource=ISSUER + "/mcp", client_id="test-client")
    else:
        claims.update(sub="1", jti="J" * 43)
    claims.update(overrides)
    return jwt.encode(claims, SECRET, algorithm="HS256")


def invoke(bridge, *, method="GET", query=None, post=None, headers=None, agent="active"):
    root, cfg = bridge
    server = {"REQUEST_METHOD": method, "HTTP_HOST": "itflow.example.com", **(headers or {})}
    env = dict(os.environ, ITFLOW_MCP_BRIDGE_CONFIG=str(cfg), TEST_AGENT=agent,
               TEST_INPUT=json.dumps({"server": server, "get": query or {}, "post": post or {}}))
    result = subprocess.run(["php", str(root / "harness.php")], env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    return result.stdout, int(result.stderr.split("STATUS=")[-1])


def test_native_login_and_explicit_consent_page(bridge):
    if os.getuid() == 0:
        pytest.skip("Production bridge deliberately rejects config writable by PHP; run as nonroot.")
    token = sign()
    html, status = invoke(bridge, query={"request": token})
    assert status == 200
    assert "Test &amp; Agent" in html and "Authorize" in html and "Deny" in html
    assert "expected-csrf" in html and token in html
    assert "Modify records" not in html
    assert invoke(bridge, query={"request": token}, agent="disabled")[1] == 403
    assert invoke(bridge, query={"request": sign(aud="https://evil.example")})[1] == 400
    assert invoke(bridge, query={"request": sign(exp=1)})[1] == 400
    assert invoke(bridge, query={"request": token + "x"})[1] == 400
    assert invoke(bridge, method="POST", post={"request": token, "decision": "allow", "csrf_token": "wrong"})[1] == 403
    # Even a valid CSRF token cannot bypass the displayed-consent transaction.
    assert invoke(bridge, method="POST", post={"request": token, "decision": "allow", "csrf_token": "expected-csrf"})[1] == 403


def test_identity_requires_exact_key_owner(bridge):
    if os.getuid() == 0:
        pytest.skip("Production bridge deliberately rejects config writable by PHP; run as nonroot.")
    headers = {"HTTP_AUTHORIZATION": "Bearer " + sign("identity"), "HTTP_X_API_KEY": KEY}
    raw, status = invoke(bridge, method="POST", headers=headers)
    assert status == 200, raw
    result = json.loads(raw)
    assert result["subject"] == "1" and len(result["epoch"]) == 64
    assert KEY not in raw and "test-hash" not in raw and "mfa-test" not in raw
    assert invoke(bridge, method="POST", headers={**headers, "HTTP_X_API_KEY": "B" * 32})[1] == 403
    assert invoke(bridge, method="POST", headers={**headers, "HTTP_AUTHORIZATION": "Bearer " + sign("identity", sub="2")})[1] == 403
    assert invoke(bridge, method="POST", headers={**headers, "HTTP_AUTHORIZATION": "Bearer " + sign("identity", iss="https://evil.example")})[1] == 403
