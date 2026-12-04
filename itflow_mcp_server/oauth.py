"""OAuth resource server for one explicitly authorized ITFlow operator.

The external identity provider owns login, consent, PKCE and client registration.
This server validates access tokens; it does not mint them.
"""
from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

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


def _guid(name: str, value: str) -> str:
    try:
        return str(UUID(value))
    except (ValueError, AttributeError, TypeError):
        raise ConfigError(f"{name} must be a GUID.") from None


@dataclass(frozen=True)
class OAuthConfig:
    issuer: str
    resource: str
    jwks_url: str
    subject: str
    client_id: str = ""
    provider: str = "generic"
    tenant_id: str = ""
    audience: str = ""
    operator_object_id: str = ""

    def __post_init__(self):
        _https("MCP_OAUTH_ISSUER", self.issuer)
        _https("MCP_OAUTH_RESOURCE", self.resource)
        _https("MCP_OAUTH_JWKS_URL", self.jwks_url)
        if urlsplit(self.resource).path != "/mcp":
            raise ConfigError("MCP_OAUTH_RESOURCE must be the exact externally reachable HTTPS /mcp URL.")
        if self.provider not in ("generic", "entra"):
            raise ConfigError("MCP_OAUTH_PROVIDER must be generic or entra.")
        if self.provider == "entra":
            # Entra v2 access tokens identify the resource app by GUID, not URL.
            # Bind to one tenant, resource, client application and user object.
            for name in ("tenant_id", "audience", "operator_object_id", "client_id"):
                object.__setattr__(self, name, _guid("MCP_OAUTH_" + name.upper(), getattr(self, name)))
            issuer = f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"
            jwks = f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys"
            if self.issuer != issuer or self.jwks_url != jwks:
                raise ConfigError("Entra issuer and JWKS must match the configured single tenant.")
            if self.subject:
                raise ConfigError("For Entra, configure operator_object_id instead of subject.")
            if self.client_id == self.audience:
                raise ConfigError("Use distinct Entra resource and OAuth client registrations.")
        elif not self.subject.strip():
            raise ConfigError("MCP_OAUTH_SUBJECT must identify the one allowed operator.")

    @classmethod
    def from_env(cls):
        fields = {name: os.environ.get("MCP_OAUTH_" + name.upper(), "").strip()
                  for name in ("issuer", "resource", "jwks_url", "subject", "client_id",
                               "provider", "tenant_id", "audience", "operator_object_id")}
        fields["provider"] = fields["provider"] or "generic"
        if fields["provider"] == "entra":
            tenant = _guid("MCP_OAUTH_TENANT_ID", fields["tenant_id"])
            fields["tenant_id"] = tenant
            fields["issuer"] = fields["issuer"] or f"https://login.microsoftonline.com/{tenant}/v2.0"
            fields["jwks_url"] = fields["jwks_url"] or f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys"
        return cls(**fields)

    def short_scopes(self, config: Config) -> list[str]:
        return ["itflow.read"] + (["itflow.write"] if config.allows_action("write") else [])

    def scopes(self, config: Config) -> list[str]:
        # The discovery document and tool metadata advertise fully qualified
        # Entra scopes. The signed JWT scp claim contains their short names.
        return [self.advertised_scope(scope) for scope in self.short_scopes(config)]

    def advertised_scope(self, scope: str) -> str:
        return f"{self.resource}/{scope}" if self.provider == "entra" else scope

    def settings(self, config: Config) -> AuthSettings:
        return AuthSettings(issuer_url=self.issuer, resource_server_url=self.resource,
                            required_scopes=self.scopes(config), validate_token_resource=True)

    def tool_meta(self, config: Config) -> dict:
        return {"securitySchemes": [{"type": "oauth2", "scopes": self.scopes(config)}]}


class JWTVerifier:
    """Accept only signed, resource-bound, scoped access tokens for the owner."""

    def __init__(self, oauth: OAuthConfig, config: Config, *, jwks_client=None):
        self.oauth = oauth
        self.scopes = set(oauth.short_scopes(config))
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
                                issuer=self.oauth.issuer,
                                audience=self.oauth.audience if self.oauth.provider == "entra" else self.oauth.resource,
                                options={"require": ["exp", "iat", "sub", "iss", "aud"]})
            if self.oauth.provider == "entra":
                if (claims.get("ver") != "2.0" or claims.get("tid") != self.oauth.tenant_id
                        or claims.get("aud") != self.oauth.audience
                        or claims.get("oid") != self.oauth.operator_object_id
                        or claims.get("azp") != self.oauth.client_id):
                    return None
                subject = claims["oid"]
                client_id = claims["azp"]
                scope = claims.get("scp", "")
            else:
                if claims["sub"] != self.oauth.subject:
                    return None
                subject = claims["sub"]
                client_id = claims.get("client_id") or claims.get("azp")
                scope = claims.get("scope", claims.get("scp", ""))
            # No application-only tokens or ID tokens without delegated scopes.
            if not isinstance(scope, str):
                return None
            scopes = set(scope.split())
            if not self.scopes.issubset(scopes):
                return None
            if not isinstance(client_id, str) or not client_id:
                return None
            if self.oauth.client_id and client_id != self.oauth.client_id:
                return None
            return AccessToken(token=token, client_id=client_id,
                               scopes=sorted(self.oauth.advertised_scope(s) for s in self.scopes),
                               expires_at=int(claims["exp"]), resource=self.oauth.resource,
                               subject=subject, claims={"iss": claims["iss"]})
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, OSError):
            return None
