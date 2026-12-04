# Microsoft Entra ID setup

**Optional alternative only.** This mode is not selected for JCITS. Do not execute the provisioning script or create Entra registrations for that deployment. See [ITFLOW-AUTH.md](ITFLOW-AUTH.md) for the native ITFlow sign-in decision.

Use the business's existing single-tenant Entra ID directory. Do not reuse an unrelated employer's directory. No additional identity-provider service or paid app is required for basic app registrations and delegated OAuth. Licensing for optional Conditional Access policies is separate.

## 1. Gather values

- Directory (tenant) ID and the authorized user's object ID from Entra.
- An HTTPS MCP resource URL under a verified domain, ending in /mcp, without a trailing slash.
- The exact ChatGPT callback URI shown by the custom MCP connection UI using **OAuth > Advanced settings > User-Defined OAuth Client**. Do not guess it.
- Verify the ChatGPT account/workspace supports custom remote MCP. Use a read-only deployment at first.

## 2. Register the resource API

In [Entra admin center](https://entra.microsoft.com), use the intended directory:
1. App registrations > New registration. Name: ITFlow MCP API. Supported account type: this organizational directory only. No redirect URI.
2. Record its Application (client) ID. In Expose an API, set the Application ID URI to the exact canonical HTTPS MCP URL.
3. Set requestedAccessTokenVersion to 2 (Manifest, Microsoft Graph format, api.requestedAccessTokenVersion).
4. Add delegated scopes itflow.read and itflow.write, admins only, with meaningful consent descriptions. Enable both, but grant only itflow.read initially. Do not create app roles or client secrets.
5. In Enterprise applications, locate this API and set Assignment required to Yes; assign only the authorized operator.

## 3. Register the ChatGPT client

1. New single-tenant app registration named ITFlow MCP - ChatGPT.
2. Authentication > Add a platform > Mobile and desktop applications. Enter the exact callback URI from ChatGPT. Use a public client and PKCE; no secret is needed. Do not enable password grant or implicit flow. Do not select Web for this public client.
3. API permissions > Add a permission > My APIs > ITFlow MCP API > Delegated permissions > itflow.read. Remove any default Graph User.Read permission if not needed. No Graph or application permissions are required for ITFlow access.
4. Require assignment in Enterprise applications for the client and assign only the operator.
5. Have an authorized administrator grant consent for the read delegated scope (prefer an operator-specific delegated grant where available). Do not grant itflow.write until the separate write deployment has been validated and approved.

## 4. Server configuration

Set private environment values as follows, using the actual registrations:
```dotenv
MCP_AUTH_MODE=oauth
MCP_API_KEY=
MCP_OAUTH_PROVIDER=entra
MCP_OAUTH_RESOURCE=https://mcp.example.com/mcp
MCP_OAUTH_TENANT_ID=<directory-tenant-id>
MCP_OAUTH_AUDIENCE=<resource-api-application-client-id>
MCP_OAUTH_CLIENT_ID=<chatgpt-client-application-client-id>
MCP_OAUTH_OPERATOR_OBJECT_ID=<authorized-user-object-id>
MCP_ALLOWED_HOSTS=mcp.example.com,mcp.example.com:443
MCP_TOOL_PERMISSIONS=read
```

Do not configure MCP_OAUTH_SUBJECT. Tenant-specific v2 issuer and JWKS endpoints are derived automatically. Use loopback binding and TLS ingress or a supported secure tunnel. The endpoint advertises fully qualified scope https://mcp.example.com/mcp/itflow.read. The Entra access token must contain the resource API GUID in aud, the authorized user object ID in oid, the expected tenant in tid, the client app ID in azp, and itflow.read in scp.

## 5. Connect and validate

In ChatGPT's user-defined OAuth client configuration, enter the ChatGPT client application's ID. Microsoft's current guidance uses client_secret_post with an empty secret for its public-client ChatGPT connector; use the options offered by the actual client. Select Create and sign in as the assigned operator. Do not enable writes yet.

Verify metadata and anonymous rejection; then verify the read-only tool listing and a harmless ITFlow read. Test rejection for a different tenant, operator, app, audience and insufficient scope. Confirm the exact OAuth exchange works; unit and simulated HTTP tests do not establish a working tenant registration or live ChatGPT connection. If Entra declines the requested resource or redirect, do not bypass audience verification. Investigate the actual authorization request and provider configuration.

References:
- https://learn.microsoft.com/en-us/entra/agent-id/secure-mcp-server-with-entra-id
- https://learn.microsoft.com/en-us/graph/mcp-server/get-started
- https://developers.openai.com/plugins/build/auth

## Optional automated provisioning

`./scripts/Initialize-EntraOAuth.ps1` provisions both registrations, service principals, operator-only assignments and a principal-specific delegated read grant. It requires PowerShell 7.2+, `Microsoft.Graph.Authentication`, an authorized administrator, the exact tenant/operator IDs, canonical MCP URL and actual ChatGPT callback. It refuses existing display names instead of taking over an existing application. Run `-WhatIf` first; the command returns a structured environment map with no secrets. If a partial failure occurs, reconcile the reported app IDs in Entra rather than blindly rerunning. The provisioning session requests delegated Graph administration permissions; these are not granted to the new ChatGPT client. The portal procedure above is an alternative if those Graph administration permissions are undesirable. No live tenant provisioning has been performed by CI.
