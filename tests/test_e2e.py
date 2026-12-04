"""End-to-end tests: real `itflow-mcp-server` process against a mock ITFlow.

- stdio transport: spawns the installed module with the MCP SDK's high-level
  Client and calls tools that hit the mock ITFlow instance.
- HTTP transport: spawns `serve-http`, checks Bearer auth (MCP_API_KEY) and a
  tool call over streamable HTTP.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

from tests.mock_itflow import app as mock_itflow_app

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MockITFlow:
    def __init__(self):
        self.port = _free_port()
        self.config = uvicorn.Config(mock_itflow_app, host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(self.config)
        self._task: asyncio.Task | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self):
        self._task = asyncio.create_task(self.server.serve())
        for _ in range(100):
            if self.server.started:
                return
            await asyncio.sleep(0.05)
        raise RuntimeError("mock ITFlow did not start")

    async def stop(self):
        self.server.should_exit = True
        if self._task:
            await self._task


def _env(mock: MockITFlow, **extra) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ITFLOW_", "MCP_"))}
    env.update(
        ITFLOW_BASE_URL=mock.base_url,
        ITFLOW_API_KEY="mock-itflow-key",
        ITFLOW_API_KEY_PASSWORD="mock-decrypt-pwd",
        MCP_LOG_LEVEL="WARNING",
    )
    env.update({k: v for k, v in extra.items() if v is not None})
    return env


def _server_params(env: dict[str, str], *args: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "itflow_mcp_server", *args],
        env=env,
        cwd=PROJECT_ROOT,
    )


@pytest.fixture()
async def mock():
    m = MockITFlow()
    await m.start()
    yield m
    await m.stop()


def _tool_text(result) -> dict:
    assert not result.is_error, f"tool returned error: {result.content[0].text}"
    return json.loads(result.content[0].text)


async def test_stdio_tool_list_and_calls(mock):
    env = _env(mock, MCP_TOOL_PERMISSIONS="read,write", MCP_ALLOWED_TOOLS="clients_read,assets_create,tickets_create,domains_read,invoices_read")
    async with Client(_server_params(env)) as client:
        tools = await client.list_tools()
        names = {t.name for t in tools.tools}
        expected = {
            "itflow_status",
            "itflow_list_modules",
            "clients_read",
            "assets_create",
            "tickets_create",
            "domains_read",
            "invoices_read",
        }
        assert expected <= names, f"missing tools: {expected - names}"
        assert len(names) == 7

        # status + ping (live call against mock ITFlow)
        data = _tool_text(await client.call_tool("itflow_status", {"ping": True}))
        assert data["ready"] is True
        assert data["ping"]["ok"] is True

        # read clients
        data = _tool_text(await client.call_tool("clients_read", {"limit": 10}))
        assert data["success"] == "True"
        assert data["count"] == 2
        assert data["data"][0]["client_name"] == "ACME Corp"

        # read one client by name
        data = _tool_text(await client.call_tool("clients_read", {"client_name": "Globex"}))
        assert data["count"] == 1
        assert data["data"][0]["client_id"] == "2"

        # create ticket
        data = _tool_text(
            await client.call_tool(
                "tickets_create",
                {"client_id": 1, "ticket_subject": "Printer offline", "ticket_priority": "High"},
            )
        )
        assert data["success"] == "True"
        assert data["data"][0]["insert_id"] == 99

        assert "credentials_read" not in names

        # module discovery
        data = _tool_text(await client.call_tool("itflow_list_modules", {}))
        assert {m["name"] for m in data["modules"]} >= {"clients", "tickets", "assets"}


async def test_stdio_missing_required_arg_rejected(mock):
    env = _env(mock, MCP_TOOL_PERMISSIONS="read,write", MCP_ALLOWED_TOOLS="tickets_create")
    async with Client(_server_params(env)) as client:
        # tickets_create requires ticket_subject
        result = await client.call_tool("tickets_create", {"client_id": 1})
        assert result.is_error


async def test_stdio_bad_itflow_key_returns_tool_error(mock):
    env = _env(mock, ITFLOW_API_KEY="wrong-key")
    async with Client(_server_params(env)) as client:
        result = await client.call_tool("clients_read", {})
        assert result.is_error
        assert "rejected the API key" in result.content[0].text


# ---------------------------------------------------------------------------
# MCP_TOOL_PERMISSIONS: tools are gated by what they do to an ITFlow object
# (read = fetch only, write = create/modify, delete = remove). Disallowed
# tools are not registered, so they never appear in tools/list.
# ---------------------------------------------------------------------------

READ_ONLY_TOOLS = {
    "itflow_status",
    "itflow_list_modules",
    "assets_read",
    "clients_read",
    "contacts_read",
    "documents_read",
    "domains_read",
    "expenses_read",
    "invoices_read",
    "invoice_items_read",
    "locations_read",
    "networks_read",
    "payments_read",
    "products_read",
    "quotes_read",
    "software_read",
    "tickets_read",
    "vendors_read",
    "certificates_read",
    "quote_items_read",
    "ticket_replies_read",
    "asset_notes_read",
    "projects_read",
    "tasks_read",
    "kb_articles_read",
}


async def _tool_names(mock, **extra) -> set[str]:
    env = _env(mock, **extra)
    async with Client(_server_params(env)) as client:
        tools = await client.list_tools()
        return {t.name for t in tools.tools}


async def test_stdio_read_only_by_default(mock):
    # Default: all enabled read tools plus helpers (credentials excluded).
    # no create/update/archive/resolve/delete tools at all.
    names = await _tool_names(mock)
    assert names == READ_ONLY_TOOLS
    assert "tickets_create" not in names
    assert "assets_delete" not in names


async def test_stdio_read_write_permissions(mock):
    names = await _tool_names(mock, MCP_TOOL_PERMISSIONS="read,write",
                              MCP_ALLOWED_TOOLS="clients_read,tickets_create")
    assert names == {"itflow_status", "itflow_list_modules", "clients_read", "tickets_create"}


async def test_stdio_status_reports_permissions(mock):
    env = _env(mock, MCP_TOOL_PERMISSIONS="read,write",
               MCP_ALLOWED_TOOLS="clients_read,tickets_create")
    async with Client(_server_params(env)) as client:
        data = _tool_text(await client.call_tool("itflow_status", {}))
        assert data["tool_permissions"] == ["read", "write"]
        data = _tool_text(await client.call_tool("itflow_list_modules", {}))
        listed = {t["tool"] for m in data["modules"] for t in m["tools"]}
        assert listed == {"clients_read", "tickets_create"}


async def test_stdio_invalid_permission_level_refuses_to_start(mock):
    env = _env(mock, MCP_TOOL_PERMISSIONS="read,bogus")
    proc = subprocess.run(
        [sys.executable, "-m", "itflow_mcp_server", "serve"],
        env=env,
        cwd=PROJECT_ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "MCP_TOOL_PERMISSIONS" in proc.stderr
    assert "bogus" in proc.stderr


async def test_http_requires_bearer_key(mock):
    port = _free_port()
    env = _env(
        mock,
        MCP_API_KEY="mcp-test-secret-key-at-least-32-characters",
        MCP_HTTP_PORT=str(port),
        MCP_HTTP_HOST="127.0.0.1",
        MCP_TOOL_PERMISSIONS="read",
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "itflow_mcp_server", "serve-http"],
        env=env,
        cwd=PROJECT_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        for _ in range(200):
            if proc.poll() is not None:
                raise RuntimeError(f"server exited early: {proc.stderr.read().decode()[:1000]}")
            try:
                async with httpx2.AsyncClient() as hc:
                    r = await hc.get(f"http://127.0.0.1:{port}/health", timeout=2)
                if r.status_code == 200:
                    break
            except (httpx2.HTTPError, OSError):
                await asyncio.sleep(0.1)
        else:
            raise RuntimeError("HTTP server did not come up")

        async with httpx2.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=10) as hc:
            # no key -> 401
            r = await hc.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert r.status_code == 401

            # An authenticated request with an unexpected Host must be rejected.
            r = await hc.post("/mcp", headers={"Authorization": "Bearer mcp-test-secret-key-at-least-32-characters", "Host": "evil.example"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert r.status_code in (400, 403, 421)

            # wrong key -> 401
            r = await hc.post(
                "/mcp",
                headers={"Authorization": "Bearer wrong"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert r.status_code == 401

        # full MCP session with the right key
        http_client = httpx2.AsyncClient(
            headers={"Authorization": "Bearer mcp-test-secret-key-at-least-32-characters"},
            timeout=httpx2.Timeout(10, read=30),
            follow_redirects=True,
        )
        async with http_client:
            async with streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http_client) as (
                read,
                write,
            ):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool("clients_read", {"limit": 5})
                    assert not result.is_error
                    data = json.loads(result.content[0].text)
                    assert data["count"] == 2
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()



async def test_expanded_workflow_calls(mock):
    env = _env(mock, MCP_TOOL_PERMISSIONS="read,write",
               MCP_ALLOWED_TOOLS="quotes_create,quotes_update,quote_items_create,ticket_replies_create")
    async with Client(_server_params(env)) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
        assert "ticket_replies_create_public" not in names
        assert "quotes_create" in names
        result = _tool_text(await client.call_tool("quotes_create", {
            "client_id": 1, "items": [{"name": "Setup", "qty": 2, "price": 150, "tax_id": "default"}]}))
        assert result["verification"]["ok"]
        assert result["verification"]["record"]["quote_amount"] == "300.00"
        assert "url" not in result and "quote_url_key" not in result["verification"]["record"]
        item = _tool_text(await client.call_tool("quote_items_create", {
            "client_id": 1, "quote_id": 99, "name": "Setup", "qty": 2, "price": 150, "tax_id": "default"}))
        assert item["verification"]["ok"]
        assert (await client.call_tool("quotes_update", {"client_id": 1, "quote_id": 100, "note": "Not a draft"})).is_error
        note = _tool_text(await client.call_tool("ticket_replies_create", {
            "client_id": 1, "ticket_id": 3, "ticket_reply": "Test note", "ticket_reply_time_worked": "00:15:00"}))
        assert note["data"][0]["reply_type"] == "Internal"


async def test_public_reply_is_separate_opt_in(mock):
    env = _env(mock, MCP_TOOL_PERMISSIONS="read,write", MCP_ALLOWED_TOOLS="ticket_replies_create_public")
    async with Client(_server_params(env)) as client:
        assert "ticket_replies_create" not in {tool.name for tool in (await client.list_tools()).tools}
        reply = _tool_text(await client.call_tool("ticket_replies_create_public", {
            "client_id": 1, "ticket_id": 3, "ticket_reply": "Test reply", "ticket_reply_time_worked": "00:15:00"}))
        assert reply["data"][0]["reply_type"] == "Public"


async def test_oauth_http_discovery_and_anonymous_rejection(mock):
    port = _free_port()
    env = _env(mock, MCP_AUTH_MODE="oauth", MCP_HTTP_PORT=str(port),
               MCP_OAUTH_ISSUER="https://idp.example.com",
               MCP_OAUTH_RESOURCE="https://mcp.example.com/mcp",
               MCP_OAUTH_JWKS_URL="https://idp.example.com/jwks",
               MCP_OAUTH_SUBJECT="operator-1")
    proc = subprocess.Popen([sys.executable, "-m", "itflow_mcp_server", "serve-http"],
                            env=env, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        async with httpx2.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=5) as hc:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(f"OAuth server exited: {proc.stderr.read().decode()[:2000]}")
                try:
                    if (await hc.get("/health")).status_code == 200:
                        break
                except (httpx2.HTTPError, OSError):
                    pass
                await asyncio.sleep(0.1)
            else:
                raise RuntimeError("OAuth server did not start")
            metadata = await hc.get("/.well-known/oauth-protected-resource/mcp")
            assert metadata.status_code == 200, metadata.text
            assert metadata.json()["resource"] == "https://mcp.example.com/mcp"
            assert metadata.json()["authorization_servers"] == ["https://idp.example.com"]
            assert "itflow.read" in metadata.json()["scopes_supported"]
            for headers in ({}, {"Authorization": "Bearer invalid"}):
                r = await hc.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                assert r.status_code == 401, r.text
                assert "resource_metadata" in r.headers["WWW-Authenticate"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
