# Secure remote authentication

**JCITS deployment decision (2026-12-04):** users must sign in using their existing ITFlow agent accounts. Do not provision an Entra application or use the existing single-operator/shared API key mode for multiple users. The native-session OAuth bridge and per-agent API authorization are implemented in native mode; follow [ITFLOW-AUTH.md](ITFLOW-AUTH.md) and complete its live deployment acceptance checks before remote multi-user deployment. This document describes currently implemented alternatives, not the selected JCITS production architecture.

The default is local bearer authentication. For ChatGPT remote connections, the server implements an OAuth resource-server mode using MCP SDK authentication and protected-resource discovery. In generic and Entra modes it does not implement an authorization server or provision an identity provider. Native mode uses the MCP SDK authorization server and an ITFlow-hosted login/consent bridge.

## Provider requirements

Use an established OAuth 2.1/OIDC provider supporting authorization code with PKCE S256, HTTPS discovery metadata, a compatible predefined OAuth client, CIMD or DCR, and resource-bound access tokens. Configure the provider to issue RS256-signed JWT access tokens, with exact issuer, audience equal to the external /mcp URL, exp, iat, sub, client_id or azp, and a space-delimited scope or scp claim. Only the configured operator subject is accepted. Configure MFA and restrict application assignment at the provider. Do not use an ID token.

The provider must support the resource indicator and ChatGPT's actual callback URI. Use the exact callback and client registration details displayed by ChatGPT, not a guessed URI. See [OpenAI authentication requirements](https://developers.openai.com/plugins/build/auth).

## Configuration

```dotenv
MCP_AUTH_MODE=oauth
MCP_API_KEY=
MCP_OAUTH_ISSUER=https://idp.example.com
MCP_OAUTH_RESOURCE=https://mcp.example.com/mcp
MCP_OAUTH_JWKS_URL=https://idp.example.com/.well-known/jwks.json
MCP_OAUTH_SUBJECT=exact-operator-subject-from-access-token
MCP_OAUTH_CLIENT_ID=registered-client-id
MCP_ALLOWED_HOSTS=mcp.example.com,mcp.example.com:443
MCP_TOOL_PERMISSIONS=read
```

MCP_OAUTH_CLIENT_ID is optional for providers using dynamic registration; when set it is enforced. OAuth mode does not accept the old static bearer key. All tools in a read-only instance require itflow.read; a write-enabled instance requires both itflow.read and itflow.write. Tool-specific allowlisting remains a separate control. Use separate deployments if separate read and write grants are required. Both modes still use a dedicated restricted ITFlow API key server-side.

Publish via TLS reverse proxy or supported secure MCP tunnel. Do not publish port 8700 directly. Forward the Authorization header, preserve the configured Host, and route both /mcp and /.well-known/oauth-protected-resource/mcp to the server. The SDK serves protected-resource metadata and rejects unauthenticated MCP requests with a discovery challenge. If the client probes the root metadata path, configure the proxy to rewrite it to the path-specific metadata endpoint. Do not log tokens.

## Acceptance checks before production

1. Inspect protected-resource metadata and verify issuer, resource and scopes match the provider configuration.
2. Verify anonymous, wrong-issuer, wrong-audience, expired, wrong-subject and insufficient-scope requests cannot invoke tools.
3. Use MCP Inspector and ChatGPT's actual custom-server connection to complete OAuth code + PKCE. Confirm correct callback registration, token audience and tool-level authorization.
4. Confirm the account supports custom remote MCP, user consent/approval for writes, and suitable privacy/retention.
5. Validate ITFlow RBAC independently with a test client. Start read-only.

CI tests token verification with generated signing keys. Real IdP enrollment, public HTTPS ingress, tunnel setup, and end-to-end ChatGPT account linking are deployment-time checks, not established by local tests.

## Microsoft Entra ID (optional alternative; not selected for JCITS)

Use two single-tenant app registrations: the ITFlow MCP resource API and a dedicated ChatGPT public OAuth client. See [ENTRA-SETUP.md](ENTRA-SETUP.md) for the registration procedure. Entra uses the resource application's client GUID as the v2 access-token audience, not the HTTPS resource URI. Entra scopes are advertised as the canonical URL plus scope name, while JWT scp uses short names. The Entra mode validates tenant ID, resource GUID, client app ID, operator object ID, delegated scopes, v2 token version and token signature/lifetime; no app-only tokens or static bearer fallback. It maps verified scopes to their fully qualified MCP names. Generic OAuth mode remains unchanged.
