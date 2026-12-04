# Native ITFlow OAuth

Decision date: 2026-12-04. Native ITFlow authentication is implemented in this repository. Deployment and compatibility with the installed ITFlow release and ChatGPT account remain unverified.

## Architecture and scope

The MCP SDK 2.3.0 supplies OAuth authorization and token protocol handlers. The native provider adds consent transaction binding, resource binding, persistent grants, token rotation and per-agent credentials. The small PHP extension runs on ITFlow's origin and reuses its existing agent login and session guards. It does not accept passwords, MFA codes or ITFlow cookies at the MCP origin. No Entra registrations are needed.

The implementation was mapped to ITFlow master at [c85b4345](https://github.com/itflow-org/itflow/tree/c85b4345cca7aa938c55ee25c35e41faa781c7ce). Verify the installed version before placing the bridge. The extension relies on that version's agent login return path, session stamp, CSRF token, force-MFA settings, user role schema and user-bound X-API-Key authentication. It performs a narrow read-only prepared query within ITFlow to verify key ownership and account state; the MCP service never accesses ITFlow's database. The regular API remains authoritative for roles, client scope and audit attribution. No ITFlow core file is replaced.

Only active ITFlow agents with a provisioned, dedicated API key are eligible. Portal accounts and service accounts cannot connect. Each tool call uses a fresh client initialized from the authenticated agent's verified credential; there is no shared-key fallback. Global MCP tool allowlists still apply. OAuth write grants must be explicitly consented to and cannot override ITFlow permissions. A read grant cannot execute write tools, even if those tools are advertised.

## OAuth lifecycle

- One explicitly registered OAuth client and exact HTTPS redirect URI; dynamic registration disabled. Public clients use PKCE; optional confidential client uses client_secret_post.
- Authorization code + S256 PKCE; state required, exact redirect and canonical resource binding, 10-minute pending transaction and 90-second single-use authorization code.
- The ITFlow consent page binds the transaction to the native authenticated agent and a session CSRF token. Signed backchannel assertions expire in 45 seconds. A separate one-time proof and the original Secure/HttpOnly browser cookie are required to complete authorization. Denial returns access_denied.
- Opaque 256-bit access tokens expire in 10 minutes. Refresh tokens rotate with the access token; the grant expires seven days after authorization, not seven days after each refresh. Reuse of a consumed authorization code or refresh token revokes the family.
- The /revoke endpoint invalidates the token family, including its current access and refresh token. An administrator can remove a mapped key, revoking the agent's grants. Key expiry, invalid ownership, disabled/archived users, password changes and MFA enrollment/policy changes invalidate a grant on its next identity check. A failed identity check, including a temporary upstream outage, fails closed and may require a new connection. Role and client-access changes are enforced by ITFlow's regular API checks. ITFlow browser logout does not automatically revoke a separately consented OAuth grant.
- State is encrypted with Fernet, stored in an owner-only directory, and updated atomically with a local filesystem lock. OAuth tokens and authorization codes are stored only as hashes; API keys are encrypted. No SQLite, additional database or new Python package is required. Native mode is Linux-only and intended for a single-host deployment. Do not share its state across replicas or use a network filesystem.

## Deployment procedure (not executed)

1. Confirm ITFlow version and the user-bound API schema, including its X-API-Key support. Test with a disposable instance before any production changes.
2. Select an HTTPS MCP origin and reserve the exact callback URI shown by the actual MCP client. Example origin: https://itflow-mcp.joelcommon.com; resource: the origin plus /mcp. Do not assume a callback URI or ChatGPT plan capability. Configure an explicitly registered public OAuth client (token endpoint authentication none). If the client requires a secret, use client_secret_post and separately mount a protected secret file.
3. Create a private host state directory owned by UID/GID 10001, mode 0700. Generate two independent random values locally: a 43-character unpadded base64url bridge secret from 32 random bytes, and a Fernet key (32 random bytes encoded as padded base64url). Store them in separate files readable by container UID 10001 only (0400). Keep them outside Git. The bridge secret is also needed in the ITFlow-side config. Do not print or paste secrets into a chat.
4. Copy itflow-bridge/mcp_oauth.php into the ITFlow installation as agent/mcp_oauth.php. Use an additive file or a controlled bind mount; do not overwrite any existing file. Copy itflow-bridge/bridge.example.json to /etc/itflow-mcp/bridge.json outside the ITFlow webroot. Set the actual ITFlow origin, MCP issuer, OAuth client ID and identical bridge secret. The config should be root-owned, group-readable by the PHP worker, mode 0640, and not writable by PHP. If necessary set ITFLOW_MCP_BRIDGE_CONFIG to the protected file path. PHP needs cURL, mysqli, normal native session access and outbound HTTPS to the MCP origin. Preserve the Host, Authorization and X-API-Key headers. Native ITFlow login-key restrictions, MFA and session policy must remain intact. If the native login return path changes, adapt the bridge and retest rather than bypassing the login guard.
5. Configure the MCP host's private .env:

```dotenv
ITFLOW_BASE_URL=https://itflow.joelcommon.com
MCP_NATIVE_ISSUER=https://itflow-mcp.joelcommon.com
MCP_NATIVE_CLIENT_ID=itflow-mcp-chatgpt
MCP_NATIVE_REDIRECT_URI=REPLACE_WITH_EXACT_CLIENT_CALLBACK
MCP_NATIVE_STATE_HOST_DIR=/var/lib/itflow-mcp/state
MCP_NATIVE_BRIDGE_SECRET_HOST_FILE=/etc/itflow-mcp-secrets/bridge
MCP_NATIVE_STATE_KEY_HOST_FILE=/etc/itflow-mcp-secrets/state-key
MCP_TOOL_PERMISSIONS=read
```

Use both Compose files:

```sh
docker compose -f docker-compose.yml -f docker-compose.native.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.native.yml up -d --build
```

The overlay sets native mode and clears static/shared API keys. The host port remains loopback-only. Configure trusted HTTPS ingress to the canonical origin, including /mcp, /.well-known/*, /authorize, /token, /revoke and /native/*; preserve canonical Host and use a trusted TLS chain. Apply ingress rate limits and request-size limits. Do not log authorization URLs, callback proofs, headers, request bodies or tokens. The PHP host must reach /native/complete over verified TLS. Never expose the plaintext listener.

6. In ITFlow Admin > API Keys, create an expiring key acting as the actual agent, not a shared service user. Use the same agent ID when provisioning it on the MCP host:

```sh
docker compose -f docker-compose.yml -f docker-compose.native.yml exec itflow-mcp itflow-mcp-server native-key set 123
```

The command prompts privately for the key, verifies ownership and active status through the bridge, stores it encrypted, and revokes any existing grants for that agent. Replace 123 with the verified agent ID. Do not provision the credential vault password. For offboarding, revoke the key in ITFlow and run the same command with native-key remove 123. Never reassign a key to a different agent; create a new key instead.

7. Connect using the actual client's pre-registered OAuth settings and confirm the native ITFlow consent flow. No Entra sign-in or identity-provider setup is involved.

## Acceptance and maintenance

The repository tests run the OAuth protocol endpoints, PHP bridge logic against a synthetic ITFlow fixture, and concurrent MCP tool calls against mocked ITFlow. They do not establish that the installed ITFlow version works with the bridge or that the live client's OAuth setup succeeds.

Before production, validate native login (including MFA/passkey or login-key policies), exact callback registration, two real test agents with disjoint client permissions, an inactive agent, role changes, key expiry/revocation, password/MFA changes, scope enforcement, refresh and explicit revocation, and audit attribution. Start with read-only. Keep writes disabled until real cross-client and workflow testing passes. Confirm ingress hardening, retention, backups and final image risk review. The PHP file may not survive upstream upgrades; track it as an extension, revalidate source compatibility and reinstall the exact reviewed version after an upgrade if needed.

Back up encrypted state and its encryption key separately; restoring an older state can resurrect old grants. On recovery, invalidate restored grants before service exposure (re-provision agent keys in a new state store if needed). Rotate the bridge secret consistently at both ends and reauthorize agents. Do not enable multiple workers or replicas without reviewing state and concurrency behavior.

## References

- [ITFlow API keys](https://docs.itflow.org/admin/api-keys)
- [ITFlow API permissions](https://docs.itflow.org/api/permissions)
- [ITFlow source](https://github.com/itflow-org/itflow/tree/c85b4345cca7aa938c55ee25c35e41faa781c7ce)
- [OpenAI OAuth requirements](https://developers.openai.com/plugins/build/auth)

No production infrastructure, tenant registrations, live agent keys or customer records have been modified.
