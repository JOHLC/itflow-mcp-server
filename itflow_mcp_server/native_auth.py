"""Native ITFlow OAuth provider using the MCP SDK's protocol handlers.

Single-host durable encrypted state; all tokens are opaque and stored as hashes.
ITFlow remains authoritative for agent status, password epoch and API permissions.
"""
from __future__ import annotations

import asyncio
import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
from cryptography.fernet import Fernet, InvalidToken
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError,
    RefreshToken, RegistrationError, TokenError, construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.routing import Route

from .config import Config, ConfigError
from .itflow import ITFlowError

logger = logging.getLogger("itflow_mcp_server.native")
ACCESS_TTL = 600
GRANT_TTL = 7 * 86400
PENDING_TTL = 600
CODE_TTL = 90
MAX_PENDING = 1024
MAX_GRANTS = 2048
MAX_REFRESHES = 2048
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
SUBJECT_RE = re.compile(r"^[1-9][0-9]{0,9}$")
EPOCH_RE = re.compile(r"^[a-f0-9]{64}$")


def _new():
    return secrets.token_urlsafe(32)


def _hash(value: str):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _now():
    return int(time.time())


def _secret_file(name):
    path = os.environ.get(name, "")
    if not path:
        raise ConfigError(f"{name} is required.")
    try:
        data = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise ConfigError(f"Cannot read {name}.") from None
    if not data or len(data) > 1024:
        raise ConfigError(f"Invalid {name}.")
    return data


def _url(value, *, path=None):
    u = urlsplit(value)
    if (u.scheme != "https" or not u.hostname or u.username or u.password
            or u.query or u.fragment or (path is not None and u.path != path)):
        raise ConfigError("Native OAuth URLs must be exact HTTPS URLs without credentials, query or fragment.")
    return value


@dataclass(frozen=True)
class NativeSettings:
    issuer: str
    resource: str
    itflow_origin: str
    client_id: str
    redirect_uri: str
    bridge_secret: str = field(repr=False)
    state_key: str = field(repr=False)
    state_dir: Path
    client_secret: str = field(default="", repr=False)

    def __post_init__(self):
        _url(self.issuer, path="")
        if self.resource != self.issuer + "/mcp":
            raise ConfigError("Native OAuth resource must be issuer + /mcp.")
        _url(self.itflow_origin, path="")
        _url(self.redirect_uri)
        if not re.fullmatch(r"[A-Za-z0-9._-]{8,128}", self.client_id):
            raise ConfigError("Configure an explicit native OAuth client ID.")
        if not TOKEN_RE.fullmatch(self.bridge_secret):
            raise ConfigError("Bridge secret must be a 32-byte random base64url value (43 characters).")
        try:
            Fernet(self.state_key.encode("ascii"))
        except (ValueError, TypeError):
            raise ConfigError("Invalid native state encryption key.") from None
        if not self.state_dir.is_absolute():
            raise ConfigError("Native state directory must be absolute.")
        if self.client_secret and len(self.client_secret) < 32:
            raise ConfigError("Confidential client secret must be at least 32 characters.")

    @classmethod
    def from_env(cls, config: Config):
        if config.itflow_api_key or config.itflow_api_key_password or config.mcp_api_keys:
            raise ConfigError("Native OAuth forbids shared ITFlow credentials and static MCP keys.")
        if not config.verify_ssl:
            raise ConfigError("Native OAuth requires verified TLS.")
        issuer = os.environ.get("MCP_NATIVE_ISSUER", "")
        return cls(
            issuer=issuer, resource=issuer + "/mcp",
            itflow_origin=config.itflow_base_url,
            client_id=os.environ.get("MCP_NATIVE_CLIENT_ID", ""),
            redirect_uri=os.environ.get("MCP_NATIVE_REDIRECT_URI", ""),
            bridge_secret=_secret_file("MCP_NATIVE_BRIDGE_SECRET_FILE"),
            state_key=_secret_file("MCP_NATIVE_STATE_KEY_FILE"),
            state_dir=Path(os.environ.get("MCP_NATIVE_STATE_DIR", "/var/lib/itflow-mcp")),
            client_secret=_secret_file("MCP_NATIVE_CLIENT_SECRET_FILE")
                if os.environ.get("MCP_NATIVE_CLIENT_SECRET_FILE") else "",
        )

    @property
    def bridge_url(self):
        return self.itflow_origin + "/agent/mcp_oauth.php"


class EncryptedState:
    """Atomic encrypted JSON transactions on a private local filesystem.

    A separate flock file serializes processes. No SQLite or new DB dependency.
    The store intentionally fails closed on corruption rather than resetting.
    """
    def __init__(self, settings: NativeSettings):
        self.path = settings.state_dir
        self.cipher = Fernet(settings.state_key.encode("ascii"))
        self.path.mkdir(mode=0o700, parents=False, exist_ok=True)
        st = self.path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise ConfigError("Native state directory must be owned by the service UID, mode 0700.")

    def _open(self, name, flags):
        fd = os.open(self.path / name, flags | os.O_NOFOLLOW, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            os.close(fd)
            raise ConfigError("Native state file permissions are unsafe.")
        return fd

    @contextmanager
    def transaction(self):
        fd = self._open("state.lock", os.O_RDWR | os.O_CREAT)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                state_fd = self._open("state.enc", os.O_RDONLY)
            except FileNotFoundError:
                data = {"version": 1, "keys": {}, "pending": {}, "codes": {}, "grants": {}}
                original = None
            else:
                with os.fdopen(state_fd, "rb") as stream:
                    raw = stream.read(32 * 1024 * 1024 + 1)
                if len(raw) > 32 * 1024 * 1024:
                    raise ConfigError("Native state exceeds its size limit.")
                try:
                    original = self.cipher.decrypt(raw)
                    data = json.loads(original)
                    if data["version"] != 1 or not all(isinstance(data[k], dict) for k in ("keys", "pending", "codes", "grants")):
                        raise ValueError()
                except (InvalidToken, ValueError, KeyError, TypeError):
                    raise ConfigError("Native state is corrupt or its key is incorrect.") from None
            now = _now()
            for collection in ("pending", "codes", "grants"):
                data[collection] = {k: v for k, v in data[collection].items() if v["expires"] > now}
            yield data
            encoded = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
            if encoded == original:
                return
            ciphertext = self.cipher.encrypt(encoded)
            if len(ciphertext) > 32 * 1024 * 1024:
                raise ConfigError("Native state capacity exceeded.")
            tmp_fd, tmp_path = tempfile.mkstemp(prefix=".state-", dir=self.path)
            try:
                with os.fdopen(tmp_fd, "wb") as stream:
                    stream.write(ciphertext)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(tmp_path, self.path / "state.enc")
                dir_fd = os.open(self.path, os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
        finally:
            os.close(fd)


class NativeProvider:
    def __init__(self, settings: NativeSettings, config: Config, *, identity_transport=None):
        if config.itflow_api_key or config.itflow_api_key_password or config.mcp_api_keys:
            raise ConfigError("Native OAuth forbids shared ITFlow credentials and static MCP keys.")
        if config.itflow_base_url != settings.itflow_origin or not config.verify_ssl:
            raise ConfigError("Native OAuth requires the configured ITFlow HTTPS origin.")
        self.cfg = settings
        self.config = config
        self.store = EncryptedState(settings)
        self.identity_transport = identity_transport
        self.allowed_scopes = ["itflow.read"] + (["itflow.write"] if config.allows_action("write") else [])
        self.client = OAuthClientInformationFull(
            client_id=settings.client_id, client_name="ITFlow MCP client",
            client_secret=settings.client_secret or None,
            redirect_uris=[settings.redirect_uri],
            token_endpoint_auth_method="client_secret_post" if settings.client_secret else "none",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"], scope=" ".join(self.allowed_scopes),
        )
        # Validate readability/encryption at startup.
        with self.store.transaction():
            pass

    def settings(self):
        return AuthSettings(
            issuer_url=self.cfg.issuer, resource_server_url=self.cfg.resource,
            required_scopes=["itflow.read"], validate_token_resource=True,
            client_registration_options=ClientRegistrationOptions(enabled=False, valid_scopes=self.allowed_scopes),
            revocation_options=RevocationOptions(enabled=True),
        )

    def tool_meta(self, write=False):
        return {"securitySchemes": [{"type": "oauth2", "scopes": ["itflow.read"] + (["itflow.write"] if write else [])}]}

    async def get_client(self, client_id):
        return self.client if client_id == self.cfg.client_id else None

    async def register_client(self, client_info):
        raise RegistrationError("invalid_client_metadata", "Dynamic registration is disabled.")

    def _sign(self, purpose, audience, **claims):
        now = _now()
        return jwt.encode({"iss": self.cfg.issuer, "aud": audience,
                           "iat": now, "exp": now + (PENDING_TTL if purpose == "authorize" else 45),
                           "purpose": purpose, **claims}, self.cfg.bridge_secret, algorithm="HS256")

    def _assertion(self, token):
        if not isinstance(token, str) or len(token) > 8192:
            raise ValueError("Invalid assertion.")
        claims = jwt.decode(token, self.cfg.bridge_secret, algorithms=["HS256"],
                            issuer=self.cfg.itflow_origin, audience=self.cfg.issuer,
                            options={"require": ["iss", "aud", "iat", "exp", "sub", "purpose", "tx", "decision", "epoch"]})
        if (claims["purpose"] != "consent" or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                or claims["exp"] - claims["iat"] > 60
                or not isinstance(claims["tx"], str) or not TOKEN_RE.fullmatch(claims["tx"])
                or not isinstance(claims["sub"], str) or not SUBJECT_RE.fullmatch(claims["sub"])
                or not isinstance(claims["epoch"], str) or not EPOCH_RE.fullmatch(claims["epoch"])
                or claims["decision"] not in ("allow", "deny")):
            raise ValueError("Invalid assertion.")
        return claims

    async def _identity(self, subject, key):
        """Check key ownership and active agent/password epoch inside ITFlow."""
        assertion = self._sign("identity", self.cfg.itflow_origin, sub=subject, jti=_new())
        try:
            async with httpx.AsyncClient(timeout=10, verify=True, follow_redirects=False,
                                         trust_env=False, transport=self.identity_transport) as hc:
                r = await hc.post(self.cfg.bridge_url,
                                  headers={"Authorization": "Bearer " + assertion, "X-API-Key": key},
                                  json={"action": "identity"})
            if r.status_code != 200 or len(r.content) > 4096:
                return None
            obj = r.json()
            if (obj.get("subject") != subject or not isinstance(obj.get("epoch"), str)
                    or not EPOCH_RE.fullmatch(obj["epoch"])):
                return None
            return obj["epoch"]
        except (httpx.HTTPError, ValueError, TypeError, AttributeError):
            return None

    async def set_key(self, subject, key):
        if not SUBJECT_RE.fullmatch(subject) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", key):
            raise ConfigError("Invalid ITFlow agent ID or API key format.")
        if not await self._identity(subject, key):
            raise ConfigError("ITFlow did not verify this key belongs to the active agent.")
        with self.store.transaction() as s:
            s["keys"][subject] = key
            self._revoke_subject(s, subject)

    def remove_key(self, subject):
        with self.store.transaction() as s:
            s["keys"].pop(subject, None)
            self._revoke_subject(s, subject)

    @staticmethod
    def _revoke_subject(s, subject):
        for collection in ("grants", "codes"):
            s[collection] = {k: v for k, v in s[collection].items() if v["subject"] != subject}
        s["pending"] = {k: v for k, v in s["pending"].items() if v.get("subject") != subject}

    async def _check_agent(self, subject, epoch):
        with self.store.transaction() as s:
            key = s["keys"].get(subject)
        if not key or not hmac.compare_digest(await self._identity(subject, key) or "", epoch):
            return None
        # Ensure the key was not replaced during the network request.
        with self.store.transaction() as s:
            return key if s["keys"].get(subject) == key else None

    async def authorize(self, client, params: AuthorizationParams):
        scopes = params.scopes or ["itflow.read"]
        if not set(scopes).issubset(self.allowed_scopes) or "itflow.read" not in scopes:
            raise AuthorizeError("invalid_scope", "Unsupported scopes.")
        if params.resource not in (None, self.cfg.resource):
            raise AuthorizeError("invalid_target", "Unknown MCP resource.")
        if (str(params.redirect_uri) != self.cfg.redirect_uri
                or not params.redirect_uri_provided_explicitly
                or not TOKEN_RE.fullmatch(params.code_challenge)
                or not params.state or len(params.state) > 2048):
            raise AuthorizeError("invalid_request", "Exact redirect, state and S256 PKCE are required.")
        tx = _new()
        with self.store.transaction() as s:
            if len(s["pending"]) >= MAX_PENDING:
                raise AuthorizeError("temporarily_unavailable", "Too many pending requests.")
            s["pending"][tx] = {
                "params": params.model_dump(mode="json"), "scopes": list(dict.fromkeys(scopes)),
                "client_id": client.client_id, "expires": _now() + PENDING_TTL,
            }
        return self.cfg.issuer + "/native/start?" + urlencode({"tx": tx})

    def _cookie_name(self, tx):
        return "__Host-itflow-mcp-" + tx

    @staticmethod
    def _browser_headers():
        return {"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}

    async def start(self, request):
        tx = request.query_params.get("tx", "")
        if not TOKEN_RE.fullmatch(tx):
            return Response("Invalid authorization request.", 400, headers=self._browser_headers())
        browser = _new()
        with self.store.transaction() as s:
            p = s["pending"].get(tx)
            if not p or p.get("browser"):
                return Response("Authorization request expired or already started.", 400, headers=self._browser_headers())
            p["browser"] = _hash(browser)
            signed = self._sign("authorize", self.cfg.itflow_origin, tx=tx, scopes=p["scopes"],
                                resource=self.cfg.resource, client_id=self.cfg.client_id)
        r = RedirectResponse(self.cfg.bridge_url + "?" + urlencode({"request": signed}),
                             status_code=303, headers=self._browser_headers())
        r.set_cookie(self._cookie_name(tx), browser, max_age=PENDING_TTL, secure=True,
                     httponly=True, samesite="lax", path="/")
        return r

    async def complete(self, request):
        # ITFlow's server-to-server callback, never a browser endpoint.
        try:
            raw = bytearray()
            async for chunk in request.stream():
                raw.extend(chunk)
                if len(raw) > 8192:
                    raise ValueError()
            obj = json.loads(raw)
            claims = self._assertion(obj["assertion"])
        except (ValueError, KeyError, TypeError, jwt.PyJWTError):
            return Response("Invalid consent response.", 400, headers=self._browser_headers())
        tx, subject, epoch = claims["tx"], claims["sub"], claims["epoch"]
        decision = claims["decision"]
        with self.store.transaction() as s:
            p = s["pending"].get(tx)
            if not p or not p.get("browser") or p.get("proof"):
                return Response("Authorization request expired or completed.", 400, headers=self._browser_headers())
        # An unprovisioned user gets an explicit denial, never the shared key.
        if decision == "allow" and not await self._check_agent(subject, epoch):
            decision = "deny"
        proof = _new()
        with self.store.transaction() as s:
            p = s["pending"].get(tx)
            if not p or p.get("proof"):
                return Response("Authorization request expired or completed.", 400, headers=self._browser_headers())
            p.update(subject=subject, epoch=epoch, decision=decision, proof=_hash(proof))
        return JSONResponse({"proof": proof}, headers=self._browser_headers())

    async def finish(self, request):
        tx, proof = request.query_params.get("tx", ""), request.query_params.get("proof", "")
        if not TOKEN_RE.fullmatch(tx) or not TOKEN_RE.fullmatch(proof):
            return Response("Invalid authorization response.", 400, headers=self._browser_headers())
        browser = request.cookies.get(self._cookie_name(tx), "")
        with self.store.transaction() as s:
            p = s["pending"].get(tx)
            if (not p or not hmac.compare_digest(p.get("browser", ""), _hash(browser))
                    or not hmac.compare_digest(p.get("proof", ""), _hash(proof))):
                return Response("Authorization response does not belong to this browser.", 400, headers=self._browser_headers())
            del s["pending"][tx]
            params = p["params"]
            if p["decision"] == "allow" and len(s["codes"]) < MAX_PENDING:
                code = _new()
                s["codes"][_hash(code)] = {
                    "subject": p["subject"], "epoch": p["epoch"], "scopes": p["scopes"],
                    "client_id": p["client_id"], "expires": _now() + CODE_TTL,
                    "challenge": params["code_challenge"], "redirect": params["redirect_uri"],
                }
                url = construct_redirect_uri(params["redirect_uri"], code=code, state=params["state"])
            else:
                url = construct_redirect_uri(params["redirect_uri"], error="access_denied", state=params["state"])
        response = RedirectResponse(url, status_code=303, headers=self._browser_headers())
        response.delete_cookie(self._cookie_name(tx), path="/", secure=True, httponly=True, samesite="lax")
        return response

    async def metadata(self, request):
        from mcp.server.auth.routes import build_metadata
        settings = self.settings()
        metadata = build_metadata(settings.issuer_url, None, settings.client_registration_options, settings.revocation_options)
        body = metadata.model_dump(mode="json", exclude_none=True)
        method = self.client.token_endpoint_auth_method
        body["token_endpoint_auth_methods_supported"] = [method]
        body["revocation_endpoint_auth_methods_supported"] = [method]
        return JSONResponse(body, headers={"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"})

    async def resource_metadata(self, request):
        return JSONResponse({"resource": self.cfg.resource, "authorization_servers": [self.cfg.issuer],
                             "scopes_supported": self.allowed_scopes, "bearer_methods_supported": ["header"]},
                            headers={"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"})

    async def revoke_http(self, request):
        # The SDK's revocation model requires a client_secret field even for
        # public clients. Reuse its client authenticator but support RFC 7009
        # public clients and revocation of expired access-token families.
        from mcp.server.auth.middleware.client_auth import ClientAuthenticator, AuthenticationError
        headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        try:
            client = await ClientAuthenticator(self).authenticate_request(request)
        except AuthenticationError:
            return JSONResponse({"error": "invalid_client"}, status_code=401, headers=headers)
        form = await request.form()
        token = form.get("token", "")
        if not isinstance(token, str) or not token:
            return JSONResponse({"error": "invalid_request"}, status_code=400, headers=headers)
        if TOKEN_RE.fullmatch(token):
            digest = _hash(token)
            with self.store.transaction() as s:
                for gid, g in list(s["grants"].items()):
                    if g["client_id"] == client.client_id and digest in (g["access"], g["refresh"], *g["used"]):
                        del s["grants"][gid]
                        logger.info("native grant revoked agent=%s", g["subject"])
                        break
        return Response(status_code=200, headers=headers)

    def routes(self):
        return [Route("/.well-known/oauth-authorization-server", self.metadata, methods=["GET"]),
                Route("/.well-known/oauth-protected-resource/mcp", self.resource_metadata, methods=["GET"]),
                Route("/revoke", self.revoke_http, methods=["POST"]),
                Route("/native/start", self.start, methods=["GET"]),
                Route("/native/complete", self.complete, methods=["POST"]),
                Route("/native/finish", self.finish, methods=["GET"])]

    async def load_authorization_code(self, client, authorization_code):
        if not TOKEN_RE.fullmatch(authorization_code):
            return None
        with self.store.transaction() as s:
            c = s["codes"].get(_hash(authorization_code))
            if not c:
                # RFC 6749: deny code reuse and revoke tokens previously issued from it.
                digest = _hash(authorization_code)
                for gid, grant in list(s["grants"].items()):
                    if grant["client_id"] == client.client_id and grant.get("code_hash") == digest:
                        del s["grants"][gid]
                        logger.warning("native authorization-code replay agent=%s grant=revoked", grant["subject"])
                        break
                return None
            if c["client_id"] != client.client_id:
                return None
            return AuthorizationCode(code=authorization_code, scopes=c["scopes"], expires_at=c["expires"],
                                     client_id=c["client_id"], code_challenge=c["challenge"],
                                     redirect_uri=c["redirect"], redirect_uri_provided_explicitly=True,
                                     resource=self.cfg.resource, subject=c["subject"])

    def _issue(self, g):
        access, refresh = _new(), _new()
        g["access"] = _hash(access)
        g["access_exp"] = min(_now() + ACCESS_TTL, g["expires"])
        g["refresh"] = _hash(refresh)
        return OAuthToken(access_token=access, token_type="Bearer",
                          expires_in=max(1, g["access_exp"] - _now()),
                          scope=" ".join(g["scopes"]), refresh_token=refresh)

    async def exchange_authorization_code(self, client, authorization_code):
        digest = _hash(authorization_code.code)
        with self.store.transaction() as s:
            c = s["codes"].get(digest)
        if not c:
            await self.load_authorization_code(client, authorization_code.code)
            raise TokenError("invalid_grant", "Authorization no longer valid.")
        if c["client_id"] != client.client_id or not await self._check_agent(c["subject"], c["epoch"]):
            raise TokenError("invalid_grant", "Authorization no longer valid.")
        tokens = None
        with self.store.transaction() as s:
            current = s["codes"].get(digest)
            if current == c and len(s["grants"]) < MAX_GRANTS:
                del s["codes"][digest]
                g = {"subject": c["subject"], "epoch": c["epoch"], "client_id": c["client_id"],
                     "scopes": c["scopes"], "expires": _now() + GRANT_TTL, "used": [], "code_hash": digest}
                tokens = self._issue(g)
                s["grants"][_new()] = g
            elif not current:
                for family, candidate in list(s["grants"].items()):
                    if candidate["client_id"] == client.client_id and candidate.get("code_hash") == digest:
                        del s["grants"][family]
                        break
        if tokens is None:
            raise TokenError("invalid_grant", "Authorization no longer valid.")
        logger.info("native consent agent=%s outcome=granted", c["subject"])
        return tokens

    @staticmethod
    def _find(s, digest, kind):
        return next(((gid, g) for gid, g in s["grants"].items() if g.get(kind) == digest), (None, None))

    async def load_refresh_token(self, client, refresh_token):
        if not TOKEN_RE.fullmatch(refresh_token):
            return None
        digest = _hash(refresh_token)
        with self.store.transaction() as s:
            gid, g = self._find(s, digest, "refresh")
            if g and g["client_id"] == client.client_id:
                return RefreshToken(token=refresh_token, client_id=g["client_id"], scopes=g["scopes"],
                                    expires_at=g["expires"], resource=self.cfg.resource, subject=g["subject"])
            # A consumed refresh token presented again invalidates the whole grant.
            for gid, g in list(s["grants"].items()):
                if g["client_id"] == client.client_id and digest in g["used"]:
                    del s["grants"][gid]
                    logger.warning("native refresh replay agent=%s grant=revoked", g["subject"])
                    break
        return None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        digest = _hash(refresh_token.token)
        with self.store.transaction() as s:
            gid, g = self._find(s, digest, "refresh")
        if not g:
            with self.store.transaction() as s:
                for family, candidate in list(s["grants"].items()):
                    if candidate["client_id"] == client.client_id and digest in candidate["used"]:
                        del s["grants"][family]
                        break
            raise TokenError("invalid_grant", "Refresh grant no longer valid.")
        if g["client_id"] != client.client_id:
            raise TokenError("invalid_grant", "Refresh grant no longer valid.")
        if not await self._check_agent(g["subject"], g["epoch"]):
            with self.store.transaction() as s:
                if s["grants"].get(gid) == g:
                    del s["grants"][gid]
            raise TokenError("invalid_grant", "Refresh grant no longer valid.")
        selected = scopes or g["scopes"]
        if not set(selected).issubset(set(g["scopes"]) & set(self.allowed_scopes)) or "itflow.read" not in selected:
            raise TokenError("invalid_scope", "Refresh cannot expand or remove the required read scope.")
        result = None
        with self.store.transaction() as s:
            current = s["grants"].get(gid)
            if current and current.get("refresh") == digest and len(current["used"]) < MAX_REFRESHES:
                current["used"].append(digest)
                current["scopes"] = list(dict.fromkeys(selected))
                result = self._issue(current)
            elif current:
                # Concurrent replay, or rotation limit: fail closed.
                del s["grants"][gid]
        if result is None:
            raise TokenError("invalid_grant", "Refresh grant revoked.")
        return result

    async def load_access_token(self, token):
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            return None
        digest = _hash(token)
        with self.store.transaction() as s:
            gid, g = self._find(s, digest, "access")
        if not g or g["access_exp"] <= _now():
            return None
        if not await self._check_agent(g["subject"], g["epoch"]):
            # Fail closed even on temporary ITFlow identity-check outages.
            with self.store.transaction() as s:
                if s["grants"].get(gid) == g:
                    del s["grants"][gid]
            return None
        with self.store.transaction() as s:
            if s["grants"].get(gid) != g:
                return None
        return AccessToken(token=token, client_id=g["client_id"], scopes=g["scopes"],
                           expires_at=g["access_exp"], resource=self.cfg.resource, subject=g["subject"],
                           claims={"iss": self.cfg.issuer})

    async def verify_token(self, token):
        return await self.load_access_token(token)

    async def revoke_token(self, token):
        digest = _hash(token.token)
        with self.store.transaction() as s:
            for gid, g in list(s["grants"].items()):
                if g["client_id"] == token.client_id and digest in (g["access"], g["refresh"], *g["used"]):
                    del s["grants"][gid]
                    logger.info("native grant revoked agent=%s", g["subject"])
                    break

    async def backend_config(self, token, action):
        """Resolve only the authenticated agent's current key; never fall back."""
        if not token or token.resource != self.cfg.resource:
            raise ITFlowError("Native ITFlow authorization required.")
        checked = await self.load_access_token(token.token)
        if (not checked or checked.subject != token.subject or checked.client_id != token.client_id
                or "itflow.read" not in checked.scopes
                or (action != "read" and ("itflow.write" not in checked.scopes or not self.config.allows_action("write")))):
            raise ITFlowError("Native ITFlow grant does not authorize this operation.")
        with self.store.transaction() as s:
            _, g = self._find(s, _hash(checked.token), "access")
            key = s["keys"].get(checked.subject)
            if not g or not key or g["access_exp"] <= _now() or g["subject"] != checked.subject:
                raise ITFlowError("Native ITFlow grant no longer valid.")
        return replace(self.config, itflow_api_key=key), checked.subject


class NativeHTTPGuard(BaseHTTPMiddleware):
    """Extra request validation where the SDK v2 token handler does not bind resource."""
    def __init__(self, app, provider):
        super().__init__(app)
        self.provider = provider

    async def dispatch(self, request, call_next):
        # No untrusted Host, including at authorization and callback routes.
        host = request.headers.get("host", "").lower()
        expected = urlsplit(self.provider.cfg.issuer).netloc.lower()
        if request.url.path != "/health" and host not in (expected, expected + ":443" if ":" not in expected else expected):
            return Response("Invalid host.", 421)
        if request.url.path in ("/token", "/revoke") and request.method == "POST":
            if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
                return JSONResponse({"error": "invalid_request"}, status_code=400, headers={"Cache-Control": "no-store"})
            # Bound the body while preserving it for the SDK through BaseHTTPMiddleware.
            try:
                size = int(request.headers.get("content-length", "-1"))
                if not 0 <= size <= 16384:
                    raise ValueError()
                body = await request.body()
                if len(body) > 16384:
                    raise ValueError()
                form = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=20)
                if any(len(v) != 1 for v in form.values()):
                    raise ValueError()
                if "resource" in form and form["resource"][0] != self.provider.cfg.resource:
                    return JSONResponse({"error": "invalid_target"}, status_code=400, headers={"Cache-Control": "no-store"})
            except (ValueError, UnicodeError):
                return JSONResponse({"error": "invalid_request"}, status_code=400, headers={"Cache-Control": "no-store"})
        return await call_next(request)
