import time
from types import SimpleNamespace
from unittest.mock import Mock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from itflow_mcp_server.config import Config, ConfigError
from itflow_mcp_server.oauth import OAuthConfig, JWTVerifier

BASE = Config(itflow_base_url="https://itflow.example.com", itflow_api_key="test")
OAUTH = OAuthConfig("https://idp.example.com", "https://mcp.example.com/mcp",
                    "https://idp.example.com/jwks", "operator-1", "chatgpt-client")

@pytest.fixture(scope="module")
def keys():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def token(keys, **changes):
    claims = {"iss": OAUTH.issuer, "aud": OAUTH.resource, "sub": OAUTH.subject,
              "client_id": OAUTH.client_id, "scope": "itflow.read",
              "iat": int(time.time()) - 1, "exp": int(time.time()) + 600}
    claims.update(changes)
    return jwt.encode(claims, keys, algorithm="RS256", headers={"kid": "test"})

def verifier(keys, config=BASE):
    jwks = Mock()
    jwks.get_signing_key_from_jwt.return_value = SimpleNamespace(key=keys.public_key())
    return JWTVerifier(OAUTH, config, jwks_client=jwks)

async def test_valid_token(keys):
    result = await verifier(keys).verify_token(token(keys))
    assert result.subject == OAUTH.subject and result.resource == OAUTH.resource

@pytest.mark.parametrize("change", [
    {"iss": "https://other.example.com"},
    {"aud": "https://other.example.com/mcp"},
    {"sub": "other-operator"},
    {"client_id": "other-client"},
    {"scope": ""},
    {"exp": 1},
    {"nbf": 4102444800},
])
async def test_invalid_claims(keys, change):
    assert await verifier(keys).verify_token(token(keys, **change)) is None

async def test_invalid_signature(keys):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert await verifier(keys).verify_token(token(other)) is None

async def test_write_scope_required(keys):
    from dataclasses import replace
    config = replace(BASE, tool_permissions=("read", "write"), allowed_tools=("tickets_create",))
    v = verifier(keys, config)
    assert await v.verify_token(token(keys)) is None
    assert await v.verify_token(token(keys, scope="itflow.read itflow.write")) is not None

def test_invalid_config():
    with pytest.raises(ConfigError):
        OAuthConfig("http://idp.example.com", OAUTH.resource, OAUTH.jwks_url, OAUTH.subject)
    with pytest.raises(ConfigError):
        OAuthConfig(OAUTH.issuer, OAUTH.resource, OAUTH.jwks_url, "")

def test_metadata():
    settings = OAUTH.settings(BASE)
    assert str(settings.resource_server_url) == OAUTH.resource
    assert settings.validate_token_resource is True
    assert OAUTH.tool_meta(BASE)["securitySchemes"][0]["scopes"] == ["itflow.read"]



async def test_authenticated_http_tool_listing(keys, monkeypatch):
    import httpx
    from itflow_mcp_server.server import build_server
    jwks = Mock()
    jwks.get_signing_key_from_jwt.return_value = SimpleNamespace(key=keys.public_key())
    monkeypatch.setattr(jwt, "PyJWKClient", lambda *args, **kwargs: jwks)
    mcp, _ = build_server(BASE, oauth=OAUTH)
    app = mcp.streamable_http_app(stateless_http=True, json_response=True)
    headers = {"Authorization": "Bearer " + token(keys),
               "Accept": "application/json, text/event-stream"}
    async with mcp.session_manager.run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://localhost:8700", headers=headers) as hc:
            r = await hc.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert r.status_code == 200, r.text
            tools = r.json()["result"]["tools"]
            assert any(t["name"] == "tickets_read" and t["_meta"]["securitySchemes"][0]["scopes"] == ["itflow.read"] for t in tools)
            assert not any(t["name"] == "tickets_create" for t in tools)
