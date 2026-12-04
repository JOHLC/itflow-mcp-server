# Native ITFlow authentication: selected architecture

Decision date: 2026-12-04. Status: accepted deployment requirement; not implemented or provisioned.

## Source findings

Reviewed ITFlow master at [c85b4345](https://github.com/itflow-org/itflow/tree/c85b4345cca7aa938c55ee25c35e41faa781c7ce), not the installed release.

- The native agent sign-in flow in login.php supports the application's existing password, MFA, passkey and configured sign-in mechanisms. includes/check_login.php and includes/load_user_session.php enforce active agent/session requirements, password-change invalidation, and MFA setup restrictions.
- The current API authenticates X-API-Key in api/v1/validate_api_key.php. api/v1/enforce_api_rbac.php loads the key's associated active agent and applies their module permissions and client allow/deny lists on every request. API keys are created/managed administratively and can be expired or revoked.
- No native OAuth authorization-server discovery, authorization-code exchange or token-issuing endpoint for third-party MCP clients was found in the reviewed ITFlow source. ITFlow's inbound identity-provider configuration and mail OAuth integrations are not an outbound OAuth authorization server.
- The existing MCP OAuth implementation is single-operator with one backend ITFlow API key. It must not be repurposed for multiple users merely by removing the subject check.

## Required flow

1. ChatGPT discovers the MCP protected-resource metadata and starts OAuth authorization code + S256 PKCE at the registered authorization server.
2. An ITFlow-side authorization/session bridge uses the existing native agent login and session guards. Users authenticate on the ITFlow origin; the MCP service never receives their password, MFA code, passkey or session cookie.
3. The bridge confirms the active agent, then displays explicit consent (which app, allowed scopes and requested resource). The grant is bound to the stable ITFlow user ID and this particular installation, not an email address. Only active staff/agent accounts are in scope initially. Customer portal contacts cannot use the current agent-only API.
4. An OAuth authorization server using a maintained library issues short-lived, resource-bound access tokens, one-time PKCE-protected authorization codes, and optionally revocable/rotating refresh tokens. A bridge outside ITFlow must receive a short-lived, single-use, authenticated assertion bound to the original transaction, not an ITFlow browser cookie.
5. For every tool request, MCP validates the OAuth client, issuer, audience, expiry, grant, scope and active identity. It selects only the matching agent's backend credential from protected server-side storage. If no credential matches, deny; never fall back to a shared key. Use native per-agent API keys initially, provisioned by an ITFlow administrator. Key expiry, revocation, deactivation and RBAC changes remain enforced by ITFlow. Validate that the installed release supports this binding before implementation.
6. The upstream API acts as the actual agent. The effective permissions are the intersection of ITFlow RBAC, the OAuth grant, and MCP tool policy. Audit records retain the real agent identity. Read-only first; no credential decryption, portal users, destructive operations or customer-facing sends by default.

## Implementation requirements

- Inspect the exact deployed ITFlow release and identify a supported installation/upgrade-safe location for the same-origin native session bridge. Upstream contribution is preferable to brittle core changes; no login-form scraping, password proxying, direct session-cookie forwarding or MCP-side database access.
- Prefer a maintained OAuth authorization server library with discovery, exact registered callback matching, S256 PKCE, state/CSRF protection, resource indicators, secure token exchange, consent, refresh rotation and revocation. No password grant or implicit flow. Static registered client initially if supported by the actual ChatGPT account.
- Refactor MCP to resolve backend credentials from verified per-request identity, not the current process-wide API client. Encrypt stored per-agent credentials, use key rotation and fail-closed revocation. Enforce token scopes at execution, including preflight and billing readback; prohibit credential crossover between concurrent requests.
- Do not issue API keys automatically by inserting database rows or invoking an administrative login endpoint. Confirm the documented administrative process for per-agent keys, and enforce expiry/revocation. No credential vault decryption passwords.
- Enforce account/grant revocation on subsequent token use and refresh. Define how password reset, role/client-scope change, disabled user, API key revocation and disconnect affect access. ITFlow API RBAC remains authoritative. Never log credentials or OAuth tokens.
- Establish storage requirements for the OAuth provider; if SQLite is considered, reassess the known SQLite findings in OS-VULNERABILITY-REVIEW.md before selecting it.
- Test against a disposable ITFlow instance using at least two agents with disjoint client access, an inactive agent, and a read-only agent. Test cross-user and cross-client access, concurrent requests, token replay, callback/PKCE validation, scope enforcement, revocation, and audit attribution. Validate actual ChatGPT OAuth linking and account/workspace eligibility.
- Keep remote production disabled until the above and the image-risk review are satisfied. Existing bearer and generic/Entra OAuth modes remain available for separate single-operator installations; neither is the JCITS multi-user solution.

## References

- [ITFlow API keys and permissions](https://docs.itflow.org/api/permissions)
- [ITFlow API key administration](https://docs.itflow.org/admin/api-keys)
- [ITFlow sign-in security](https://docs.itflow.org/admin/security)
- [ITFlow source: API RBAC](https://github.com/itflow-org/itflow/blob/c85b4345cca7aa938c55ee25c35e41faa781c7ce/api/v1/enforce_api_rbac.php)
- [OpenAI OAuth requirements](https://developers.openai.com/plugins/build/auth)

No Entra registrations, native OAuth bridge, per-user key store, or live authentication changes have been made.
