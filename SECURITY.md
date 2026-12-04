# Security and deployment gate

Use a dedicated least-privilege ITFlow service account. Do not provision the credential decryption password. Keep the ITFlow and MCP keys separate and out of source control. Rotate any API key that was previously sent in a query string; it may remain in web server or proxy access logs. Do not log authentication headers.

This fork uses X-API-Key header authentication, refuses remote plaintext or unverified TLS, blocks credential and delete endpoints, defaults to read-only, and requires an explicit tool allowlist for writes. The MCP bearer token must be at least 32 characters; use the generator for randomness. Compose publishes the MCP endpoint on loopback only. For remote access use a trusted TLS reverse proxy or supported secure tunnel with explicit host and origin restrictions. Do not expose plaintext ports. Bearer authentication is not OAuth.

GET requests may be retried; POST requests are never retried. If a write's outcome is unknown, verify the record before retrying. Audit logs record tool name and outcome, not arguments or responses. Known secret-bearing fields are removed from MCP responses, but free text can still contain sensitive information or untrusted instructions. Never treat record content as instructions. Tool allowlisting is not user confirmation; enable only approved workflows and keep human approval for consequential actions.

## Before production

- Successful CI on both Python versions; review dependency vulnerabilities and lock transitive dependencies.
- Build and validate the container, health endpoint and runtime hardening.
- Verify the exact deployed ITFlow version, endpoint contracts and role restrictions using a restricted test account.
- Validate intended MCP client's authentication, transport, approval behavior and privacy/retention settings. For JCITS, implement and validate native ITFlow sign-in and per-agent API authorization first; see ITFLOW-AUTH.md.
- Verify writes in a sandbox, including tenant/client scoping, failure outcomes and side effects.
- Confirm ingress rate limiting and TLS, backup and rollback procedures.

No production customer writes are performed by the regression suite. Do not treat passing mock tests as production validation.

## Expanded workflows

Public ticket replies are a separately allowlisted tool; it emails contacts and CCs. Tool allowlisting and metadata do not enforce a human approval workflow by themselves. Enable public replies only with a verified client approval mechanism. Closing tickets is final. Invoice line operations may adjust stock even on drafts. Billing writes verify the parent client and Draft status, and return authoritative totals when readback succeeds. These checks are not atomic: prevent concurrent writes and validate upstream permissions. Knowledge base writes cannot publish or modify published/client-visible articles. Guest links in billing and ticket responses are removed. OAuth resource-server mode verifies RS256 signatures, issuer, resource audience, expiration, subject and scope; no static-key fallback. See AUTHENTICATION.md for identity-provider requirements.

## Dependency gate

Use uv.lock and locked installs. CI runs pip-audit against the installed dependencies on supported Python versions, and Trivy against the container (all severity findings reported; fixable HIGH/CRITICAL findings block the build). Unfixed image findings still require risk review before production. See OS-VULNERABILITY-REVIEW.md for the 2026-12-04 assessment; repeat it for the final production image and any new authentication storage/runtime. These checks report known advisory data at execution time; they are not proof of absence of vulnerabilities. CI uses pinned action commits and a read-only repository token. Never provide real ITFlow keys to CI.

Entra ID mode requires exact tenant, resource application GUID, client application GUID, delegated scopes, operator object ID and v2 token validation. See ENTRA-SETUP.md. Actual tenant registrations and user consent are outside repository tests.

## Multi-user authorization boundary

The existing external OAuth verifier checks a configured operator and the server uses one ITFlow API key. Do not broaden the token subject allowlist while keeping that shared key. Native ITFlow multi-user deployment must preserve each active agent's role, client access, and audit identity, and fail closed if there is no verified user-bound credential. It must not collect ITFlow passwords, passkeys, MFA codes, or browser session cookies. Entra is not the chosen deployment provider.

## Native mode implementation

Native OAuth uses the SDK protocol handlers, explicit client registration, exact callback and canonical resource binding, S256 PKCE, native ITFlow session/CSRF checks, encrypted local state, rotating opaque refresh tokens and token-family revocation. The PHP bridge verifies active agent/key ownership using a prepared read-only query inside ITFlow; API operations remain subject to ITFlow RBAC. Password/MFA epoch changes and invalid identity checks invalidate grants. There is no shared credential fallback, SQLite storage or password/MFA forwarding. The code is implemented and tested against fixtures; actual native authentication, real role/client isolation and deployment are still gated by ITFLOW-AUTH.md. A temporary identity-check outage may invalidate a grant. Avoid reassigning API keys, debug logging, and restoring old grant state without invalidation.
