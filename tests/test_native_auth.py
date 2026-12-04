"""Protocol-level native OAuth tests with a synthetic ITFlow identity boundary."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.provider import TokenError
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.routing import Mount

from itflow_mcp_server.config import Config, ConfigError
from itflow_mcp_server.native_auth import NativeProvider, NativeSettings, NativeHTTPGuard
from itflow_mcp_server.server import build_server
from itflow_mcp_server.itflow import ITFlowClient

ISSUER = "https://mcp.example.com"
ITFLOW = "https://itflow.example.com"
REDIRECT = "https://chatgpt.com/connector/oauth/test-client"
CLIENT_ID = "native-test-client"
BRIDGE = "A" * 43
KEYS = {"1": "B" * 32, "2": "C" * 32, "3": "D" * 32}
EPOCHS = {"1": "a" * 64, "2": "b" * 64, "3": "c" * 64}
VERIFIER = "v" * 43
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


class Identity:
    def __init__(self):
        self.epochs = dict(EPOCHS)
        self.keys = dict(KEYS)

    def __call__(self, request):
        assert request.url.path == "/agent/mcp_oauth.php"
        claims = jwt.decode(request.headers["Authorization"].split()[1], BRIDGE,
                            algorithms=["HS256"], audience=ITFLOW, issuer=ISSUER)
        sub = claims["sub"]
        if sub not in self.epochs or request.headers["X-API-Key"] != self.keys.get(sub):
            return httpx.Response(403)
        return httpx.Response(200, json={"subject": sub, "epoch": self.epochs[sub]})


@pytest.fixture
def setup(tmp_path):
    cfg = Config(itflow_base_url=ITFLOW, itflow_api_key="", tool_permissions=("read", "write"),
                 allowed_tools=("clients_read", "tickets_create"))
    settings = NativeSettings(issuer=ISSUER, resource=ISSUER + "/mcp", itflow_origin=ITFLOW,
                              client_id=CLIENT_ID, redirect_uri=REDIRECT, bridge_secret=BRIDGE,
                              state_key=Fernet.generate_key().decode(), state_dir=tmp_path / "private")
    identity = Identity()
    provider = NativeProvider(settings, cfg, identity_transport=httpx.MockTransport(identity))
    return provider, identity


def consent(provider, tx, agent, decision="allow", **overrides):
    now = int(time.time())
    claims = {"iss": ITFLOW, "aud": ISSUER, "iat": now, "exp": now + 45, "purpose": "consent",
              "tx": tx, "sub": agent, "epoch": EPOCHS[agent], "decision": decision}
    claims.update(overrides)
    return jwt.encode(claims, BRIDGE, algorithm="HS256")


def app_for(provider):
    mcp, state = build_server(provider.config, native=provider)
    from mcp.server.transport_security import TransportSecuritySettings
    app = mcp.streamable_http_app(stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
            allowed_hosts=['mcp.example.com', 'mcp.example.com:443'], allowed_origins=[]))
    outer = Starlette(routes=[*provider.routes(), Mount("/", app)],
                      middleware=[Middleware(NativeHTTPGuard, provider=provider)])
    return mcp, outer


def params(scopes="itflow.read"):
    return {"response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT,
            "code_challenge": CHALLENGE, "code_challenge_method": "S256", "state": "test-state",
            "scope": scopes, "resource": ISSUER + "/mcp"}


async def start(hc, scopes="itflow.read"):
    r = await hc.get("/authorize", params=params(scopes))
    assert r.status_code in (302, 303, 307), r.text
    u = r.headers["location"]
    tx = parse_qs(urlsplit(u).query)["tx"][0]
    r = await hc.get(u)
    assert r.status_code == 303
    assert r.headers["location"].startswith(ITFLOW + "/agent/mcp_oauth.php?")
    return tx


async def finish(hc, provider, tx, agent, decision="allow"):
    r = await hc.post("/native/complete", json={"assertion": consent(provider, tx, agent, decision)})
    assert r.status_code == 200, r.text
    proof = r.json()["proof"]
    r = await hc.get("/native/finish", params={"tx": tx, "proof": proof})
    assert r.status_code == 303, r.text
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["state"] == ["test-state"]
    return q


async def exchange(hc, code, **overrides):
    body = {"grant_type": "authorization_code", "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT, "code": code, "code_verifier": VERIFIER,
            "resource": ISSUER + "/mcp"}
    body.update(overrides)
    return await hc.post("/token", data=body)


async def login(hc, provider, agent, scopes="itflow.read"):
    tx = await start(hc, scopes)
    q = await finish(hc, provider, tx, agent)
    r = await exchange(hc, q["code"][0])
    assert r.status_code == 200, r.text
    return r.json()


async def refresh(hc, token, **overrides):
    body = {"grant_type": "refresh_token", "client_id": CLIENT_ID,
            "refresh_token": token, "resource": ISSUER + "/mcp"}
    body.update(overrides)
    return await hc.post("/token", data=body)


async def tool(hc, token, name, arguments=None):
    return await hc.post("/mcp", headers={"Authorization": "Bearer " + token,
                         "Accept": "application/json, text/event-stream"},
                         json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments or {}}})


async def test_full_flow_pkce_refresh_revoke(setup):
    p, ident = setup
    await p.set_key("1", KEYS["1"])
    mcp, app = app_for(p)
    async with mcp.session_manager.run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as hc:
            meta = (await hc.get("/.well-known/oauth-authorization-server")).json()
            assert meta["issuer"] == ISSUER and meta["code_challenge_methods_supported"] == ["S256"]
            assert meta["token_endpoint_auth_methods_supported"] == ["none"]
            assert "registration_endpoint" not in meta
            assert meta["revocation_endpoint"] == ISSUER + "/revoke"
            resource = (await hc.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert resource["scopes_supported"] == ["itflow.read", "itflow.write"]
            tx = await start(hc)
            q = await finish(hc, p, tx, "1")
            code = q["code"][0]
            assert (await exchange(hc, code, code_verifier="x" * 43)).status_code == 400
            assert (await exchange(hc, code, redirect_uri="https://evil.example/callback")).status_code == 400
            assert (await exchange(hc, code, resource="https://evil.example/mcp")).status_code == 400
            r = await exchange(hc, code)
            assert r.status_code == 200, r.text
            tokens = r.json()
            assert (await p.load_access_token(tokens["access_token"])).subject == "1"
            assert (await exchange(hc, code)).status_code == 400
            assert await p.load_access_token(tokens["access_token"]) is None
            tokens = await login(hc, p, "1")
            assert (await refresh(hc, tokens["refresh_token"], scope="itflow.read itflow.write")).status_code == 400
            r = await refresh(hc, tokens["refresh_token"])
            assert r.status_code == 200, r.text
            rotated = r.json()
            assert rotated["refresh_token"] != tokens["refresh_token"]
            assert await p.load_access_token(tokens["access_token"]) is None
            assert await p.load_access_token(rotated["access_token"]) is not None
            assert (await refresh(hc, tokens["refresh_token"])).status_code == 400
            assert await p.load_access_token(rotated["access_token"]) is None
            tokens = await login(hc, p, "1")
            r = await hc.post("/revoke", data={"client_id": CLIENT_ID, "token": tokens["refresh_token"]})
            assert r.status_code == 200, r.text
            assert await p.load_access_token(tokens["access_token"]) is None
            assert (await refresh(hc, tokens["refresh_token"])).status_code == 400


async def test_consent_browser_binding_and_deny(setup):
    p, ident = setup
    await p.set_key("1", KEYS["1"])
    mcp, app = app_for(p)
    async with mcp.session_manager.run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as hc, \
                   httpx.AsyncClient(transport=transport, base_url=ISSUER) as other:
            assert (await hc.get("/authorize", params={**params(), "redirect_uri": "https://evil.example"})).status_code >= 400
            tx = await start(hc)
            assert (await hc.post("/native/complete", json={"assertion": consent(p, tx, "1", aud="https://evil.example")})).status_code == 400
            r = await hc.post("/native/complete", json={"assertion": consent(p, tx, "1")})
            proof = r.json()["proof"]
            assert (await other.get("/native/finish", params={"tx": tx, "proof": proof})).status_code == 400
            assert (await hc.get("/native/finish", params={"tx": tx, "proof": "X" * 43})).status_code == 400
            assert (await hc.get("/native/finish", params={"tx": tx, "proof": proof})).status_code == 303
            assert (await hc.get("/native/finish", params={"tx": tx, "proof": proof})).status_code == 400
            tx = await start(hc)
            assert (await finish(hc, p, tx, "1", "deny"))["error"] == ["access_denied"]
            tx = await start(hc)
            assert (await finish(hc, p, tx, "3"))["error"] == ["access_denied"]


async def test_real_mcp_concurrent_isolation_and_scope(setup, monkeypatch):
    p, ident = setup
    for subject in ("1", "2"):
        await p.set_key(subject, KEYS[subject])
    calls = []
    async def request(self, method, path, **kwargs):
        key = self._config.itflow_api_key
        await asyncio.sleep(0.01)
        calls.append((key, method, path))
        subject = next(s for s, k in KEYS.items() if k == key)
        return {"success": "True", "count": 1, "data": [{"client_id": subject, "client_name": "Agent " + subject}]}
    monkeypatch.setattr(ITFlowClient, "_request", request)
    mcp, app = app_for(p)
    async with mcp.session_manager.run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as a, \
                   httpx.AsyncClient(transport=transport, base_url=ISSUER) as b:
            ta = (await login(a, p, "1"))["access_token"]
            tb = (await login(b, p, "2", "itflow.read itflow.write"))["access_token"]
            results = await asyncio.gather(tool(a, ta, "clients_read"), tool(b, tb, "clients_read"))
            for i, r in enumerate(results, 1):
                assert r.status_code == 200, r.text
                result = r.json()["result"]
                assert not result.get("isError", False), result
                assert json.loads(result["content"][0]["text"])["data"][0]["client_id"] == str(i)
            assert {c[0] for c in calls} == {KEYS["1"], KEYS["2"]}
            before = len(calls)
            r = await tool(a, ta, "tickets_create", {"client_id": 1, "ticket_subject": "test"})
            assert r.json()["result"]["isError"]
            assert len(calls) == before
            r = await tool(b, tb, "tickets_create", {"client_id": 2, "ticket_subject": "test"})
            assert not r.json()["result"].get("isError", False), r.text
            assert calls[-1][0] == KEYS["2"]
            ident.epochs.pop("2")
            assert (await tool(b, tb, "clients_read")).status_code == 401
            assert (await tool(a, ta, "clients_read")).status_code == 200


async def test_persistent_encrypted_state_and_rotation(setup):
    p, identity = setup
    await p.set_key("1", KEYS["1"])
    with pytest.raises(ConfigError):
        await p.set_key("2", KEYS["1"])
    mcp, app = app_for(p)
    async with mcp.session_manager.run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as hc:
            t = await login(hc, p, "1")
    raw = (p.cfg.state_dir / "state.enc").read_bytes()
    assert KEYS["1"].encode() not in raw and t["access_token"].encode() not in raw
    p2 = NativeProvider(p.cfg, p.config, identity_transport=httpx.MockTransport(identity))
    assert (await p2.load_access_token(t["access_token"])).subject == "1"
    identity.epochs["1"] = "d" * 64
    assert await p2.load_access_token(t["access_token"]) is None
    identity.epochs["1"] = EPOCHS["1"]
    assert await p2.load_access_token(t["access_token"]) is None
    p2.remove_key("1")
    with p2.store.transaction() as s:
        assert "1" not in s["keys"] and not s["grants"]
    with pytest.raises(ConfigError):
        NativeProvider(replace(p.cfg, state_key=Fernet.generate_key().decode()), p.config)
    with pytest.raises(ConfigError):
        NativeProvider(p.cfg, replace(p.config, itflow_api_key=KEYS["1"]))


async def test_bad_host_and_resource(setup):
    p, _ = setup
    mcp, app = app_for(p)
    async with mcp.session_manager.run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as hc:
            assert (await hc.get("/.well-known/oauth-authorization-server", headers={"Host": "evil.example"})).status_code == 421
            assert (await hc.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).status_code == 401
