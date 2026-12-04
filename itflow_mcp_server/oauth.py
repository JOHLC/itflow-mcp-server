"""OAuth resource server for one explicitly authorized ITFlow operator.

The external identity provider owns login, consent, PKCE and client registration.
This server validates access tokens; it does not mint them.
"""
from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from urllib.parse import urlsplit

import jwt
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings

from .config import Config, ConfigError


def _https(name: str, value: str) -> str:
    try:
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or url.username or url.password
                or url.fragment or url.query):
            raise ValueError()
    except ValueError:
        raise ConfigError(f"{name} must be an absolute HTTPS URL without credentials, query or fragment.") from None
    return value


@dataclass(frozen=True)
class OAuthConfig:
    issuer: str
    resource: str
    jwks_url: str
    subject: str
    client_id: str = ""

    def __post_init__(self):
        _https("MCP_OAUTH_ISSUER", self.issuer)
        _https("MCP_OAUTH_RESOURCE", self.resource)
        _https("MCP_OAUTH_JWKS_URL", self.jwks_url)
        if urlsplit(self.resource).path != "/mcp":
            raise ConfigError("MCP_OAUTH_RESOURCE must be the exact externally reachable HTTPS /mcp URL.")
        if not self.subject.strip():
            raise ConfigError("MCP_OAUTH_SUBJECT must identify the one allowed operator.")

    @classmethod
    def from_env(cls):
        return cls(**{name: os.environ.get("MCP_OAUTH_" + name.upper(), "").strip()
                      for name in ("issuer", "resource", "jwks_url", "subject", "client_id")})

    def scopes(self, config: Config) -> list[str]:
        # All tools on this instance require this scope set. Use separate
        # instances for read-only and write-enabled connections if desired.
        return ["itflow.read"] + (["itflow.write"] if config.allows_action("write") else [])

    def settings(self, config: Config) -> AuthSettings:
        return AuthSettings(issuer_url=self.issuer, resource_server_url=self.resource,
                            required_scopes=self.scopes(config), validate_token_resource=True)

    def tool_meta(self, config: Config) -> dict:
        return {"securitySchemes": [{"type": "oauth2", "scopes": self.scopes(config)}]}


class JWTVerifier:
    """Accept only signed, resource-bound, scoped access tokens for the owner."""

    def __init__(self, oauth: OAuthConfig, config: Config, *, jwks_client=None):
        self.oauth = oauth
        self.scopes = set(oauth.scopes(config))
        self.jwks = jwks_client or jwt.PyJWKClient(oauth.jwks_url, cache_jwk_set=True,
                                                   lifespan=300, timeout=5)
        # Serialize refreshes to avoid concurrent cache-miss requests.
        self.lock = asyncio.Lock()

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or len(token) > 16384:
            return None
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
                return None
            async with self.lock:
                signing_key = await asyncio.to_thread(self.jwks.get_signing_key_from_jwt, token)
            claims = jwt.decode(token, signing_key.key, algorithms=["RS256"],
                                issuer=self.oauth.issuer, audience=self.oauth.resource,
                                options={"require": ["exp", "iat", "sub", "iss", "aud"]})
            if claims["sub"] != self.oauth.subject:
                return None
            # Providers must mint access tokens with OAuth scopes. ID tokens
            # without a scope claim are rejected even if otherwise valid.
            scope = claims.get("scope", claims.get("scp", ""))
            if not isinstance(scope, str):
                return None
            scopes = set(scope.split())
            if not self.scopes.issubset(scopes):
                return None
            client_id = claims.get("client_id") or claims.get("azp")
            if not isinstance(client_id, str) or not client_id:
                return None
            if self.oauth.client_id and client_id != self.oauth.client_id:
                return None
            return AccessToken(token=token, client_id=client_id, scopes=sorted(scopes),
                               expires_at=int(claims["exp"]), resource=self.oauth.resource,
                               subject=claims["sub"], claims={"iss": claims["iss"]})
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, OSError):
            return None
