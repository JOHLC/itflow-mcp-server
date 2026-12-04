# ITFlow MCP Server

An unofficial, MIT-licensed MCP server for the [ITFlow](https://www.itflow.org/) v1 REST API, forked from [asrrin29/itflow-mcp-server](https://github.com/asrrin29/itflow-mcp-server). The original author is Prime Time IT; this fork includes AI-assisted changes. It is not affiliated with ITFlow.

This fork prioritizes safe, read-only access with explicitly enabled individual write tools. **Not approved for production until the checks in [SECURITY.md](SECURITY.md) pass.** The upstream reported testing against ITFlow 26.08.2; this fork has not been validated against a live ITFlow instance.

## Supported tools

The expanded workflow endpoints are mapped against [ITFlow master at c85b4345](https://github.com/itflow-org/itflow/tree/c85b4345cca7aa938c55ee25c35e41faa781c7ce/api/v1). Verify availability in your installed version before enabling writes.

| Module | Available tool actions (subject to permissions) |
| --- | --- |
| assets | read, create, update |
| certificates | read, create |
| clients | read, create, update, archive, unarchive |
| contacts | read, create, update, archive, unarchive |
| documents | read, create, update |
| domains, expenses | read |
| invoices, quotes | read, draft create/update with optional typed items |
| invoice_items, quote_items | read, draft create/update |
| locations | read, create |
| networks, payments, products, software, vendors | read |
| tickets | read, create, update, resolve, close, reopen (resolved only) |
| ticket_replies | read, create internal note/time, update internal note/time, separately allowlisted create_public |
| asset_notes | read, create |
| projects | read, create, update, complete, reopen |
| tasks | read, create, update, complete/incomplete |
| kb_articles | read, create/update agent-only drafts |

Tools use the module_action naming convention (e.g. tickets_read). itflow_status and itflow_list_modules are always present; the status ping is permitted only when clients_read is enabled. Credential and permanent-delete tools are disabled. See [API-COVERAGE.md](API-COVERAGE.md) for gaps in the current ITFlow API.

## Getting started

Requires Python 3.10+ and MCP Python SDK 2.3.0, pinned in pyproject.toml. Create a restricted ITFlow API key using a dedicated service account. Use the X-API-Key header; disable legacy URL keys at ITFlow when possible.

```sh
python -m pip install .
cp .env.example .env
itflow-mcp-server gen-key
# Store the generated token and ITFlow key securely in .env or the runtime environment.
itflow-mcp-server check
itflow-mcp-server serve-http
```

The default MCP endpoint is http://127.0.0.1:8700/mcp (local use only). Clients send Authorization: Bearer followed by the generated MCP token. /health is an unauthenticated liveness probe, not an ITFlow connectivity check. Stdio: run itflow-mcp-server serve; no MCP bearer token is needed for that local transport.

## Configuration

| Environment variable | Default / meaning |
| --- | --- |
| ITFLOW_BASE_URL | Required. HTTPS base URL without /api/v1. |
| ITFLOW_API_KEY | Required. Restricted ITFlow key. |
| MCP_API_KEY | Required for HTTP. Random token of at least 32 characters, or comma-separated tokens. |
| MCP_HTTP_HOST | 127.0.0.1 |
| MCP_HTTP_PORT | 8700 |
| MCP_ALLOWED_HOSTS | Additional explicit Host values for ingress. |
| MCP_ALLOWED_ORIGINS | Additional trusted browser origins. |
| MCP_TOOL_PERMISSIONS | read; optionally read,write with explicit allowlist. |
| MCP_ALLOWED_TOOLS | Empty permits all implemented safe read tools; nonempty restricts both reads and writes. |
| ITFLOW_VERIFY_SSL | true; disabling verification is rejected for remote ITFlow. |
| ITFLOW_TIMEOUT | 30 seconds (max 120). |
| ITFLOW_MAX_RETRIES | 2 (GET only, max 5). |
| MCP_LOG_LEVEL | INFO. |

To enable a narrowly scoped workflow:

```dotenv
MCP_TOOL_PERMISSIONS=read,write
MCP_ALLOWED_TOOLS=clients_read,tickets_read,tickets_create
```

This is authorization, not a user confirmation mechanism. Never enable writes before validating scope, notification side effects and the intended client's approval behavior. Read results may still contain sensitive customer text. Requests limit pages to 100 records. POST requests are never automatically retried.

## Docker

```sh
docker compose up -d --build
curl http://127.0.0.1:8700/health
```

The container runs as a non-root user with a read-only filesystem, dropped capabilities and bounded logs. Compose publishes only to loopback. For remote use, put a secure TLS reverse proxy or supported MCP tunnel in front of it. Configure MCP_ALLOWED_HOSTS to match the actual Host value and MCP_ALLOWED_ORIGINS for permitted browser origins; never expose the unencrypted port directly. For remote OAuth mode, see [AUTHENTICATION.md](AUTHENTICATION.md). The default bearer mode is intended for trusted local clients. Multi-user native ITFlow authentication is implemented in native mode. Use the native Compose overlay and follow ITFLOW-AUTH.md; never expose a shared API key to multiple signed-in users.

## Workflow safety

All writes are opt-in by tool name. Public ticket replies email the customer and CCs; enable that distinct tool only if required, with explicit user approval. Closing is final, unlike resolution. Financial updates are restricted to verified drafts and matching client/parent IDs. ITFlow computes totals, and successful writes return a limited readback when possible. Draft invoices can affect tracked inventory. Read-before-write is not atomic; avoid concurrent edits. Sending/accepting/declining quotes, invoice sending, payment recording, publication, and destructive line removal remain disabled. Knowledge base writes are restricted to unpublished agent-only drafts. See SECURITY.md for deployment gates.

## Tests

```sh
python -m pip install '.[dev]'
python -m pytest -q
python -m pip check
```

CI runs against Python 3.10 and 3.12. Tests use a mock ITFlow instance, not real customer data. See the Actions tab for actual results.

## License

[MIT](LICENSE). Original copyright and license are retained.

## Reproducible dependencies

The committed uv.lock fixes direct and transitive versions plus distribution hashes across supported platforms. Install with uv 0.13.2 and run uv sync --locked --no-install-project --no-build --extra dev for development. Run uv run --no-sync python -m pytest -q. Docker uses the same locked dependency graph without development dependencies or source builds. CI audits installed dependencies on both Python versions, scans the built image, and checks the real Docker Compose runtime. Refresh deliberately with uv lock --upgrade, review the diff, and run CI before merging. Dependabot is configured to propose updates. The Docker build applies published Debian security updates and removes the unused runtime package installer. Rebuild with docker compose build --pull --no-cache to refresh OS packages; base-image tags and OS package versions are not locked by uv.lock.

Native ITFlow agent OAuth is implemented. See [ITFLOW-AUTH.md](ITFLOW-AUTH.md) for setup, required per-agent API keys, and validation gates. JCITS uses this mode, not Entra. Existing bearer and single-operator OAuth modes are optional alternatives. See [OS-VULNERABILITY-REVIEW.md](OS-VULNERABILITY-REVIEW.md) for the reviewed container findings.

## Native ITFlow authentication

Use [ITFLOW-AUTH.md](ITFLOW-AUTH.md) and the native Compose overlay. Users authenticate on ITFlow's own origin and consent to scopes; API requests use individually verified agent keys. The native-key CLI prompts for secrets and never accepts them as command-line arguments. The server has a seven-day maximum OAuth grant lifetime, 10-minute access tokens, rotating refresh tokens, and family revocation. The implementation is tested against synthetic identities and mocked API responses; deployment against a live ITFlow instance is not yet verified.
