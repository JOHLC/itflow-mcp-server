"""A minimal mock ITFlow v1 API server for end-to-end tests.

Implements just enough of the documented response contract
(https://docs.itflow.org/api) to exercise the MCP server:
- GET  /api/v1/{module}/read.php (X-API-Key header)
- POST /api/v1/{module}/{function}.php (JSON body, X-API-Key header)
- standard {"success", "message", "count", "data"} envelope
"""

from __future__ import annotations

from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

VALID_KEY = "mock-itflow-key"
VALID_PWD = "mock-decrypt-pwd"

_CLIENTS = [
    {"client_id": "1", "client_name": "ACME Corp"},
    {"client_id": "2", "client_name": "Globex"},
]


def _auth_ok(request: Request) -> bool:
    if request.method == "GET":
        return request.headers.get("X-API-Key") == VALID_KEY
    return False  # POST checked after body parse


async def _read(request: Request) -> JSONResponse:
    if request.headers.get("X-API-Key") != VALID_KEY:
        return JSONResponse(
            {"success": "False", "message": "Authentication failed. API key is invalid or has expired."},
            status_code=401,
        )
    module = request.url.path.split("/")[3]
    if module == "credentials" and request.query_params.get("api_key_decrypt_password") != VALID_PWD:
        return JSONResponse({"success": "False", "message": "Decrypt password invalid."})
    if module in ("quotes", "invoices"):
        kind = "quote" if module == "quotes" else "invoice"
        doc_id = request.query_params.get(kind + "_id")
        if doc_id in ("99", "100"):
            return JSONResponse({"success": "True", "count": 1, "data": [{
                kind + "_id": doc_id, kind + "_client_id": "1",
                kind + "_status": "Draft" if doc_id == "99" else "Sent",
                kind + "_amount": "300.00", kind + "_url_key": "never-return-this",
            }]})
    if module == "clients":
        data = _CLIENTS
        name = request.query_params.get("client_name")
        if name:
            data = [c for c in data if c["client_name"] == name]
        limit = request.query_params.get("limit")
        if limit:
            data = data[: int(limit)]
        return JSONResponse({"success": "True", "message": "Success", "count": len(data), "data": data})
    return JSONResponse({"success": "True", "message": "Success", "count": 0, "data": []})


async def _create(request: Request) -> JSONResponse:
    body = await request.json()
    if request.headers.get("X-API-Key") != VALID_KEY:
        return JSONResponse(
            {"success": "False", "message": "Authentication failed. API key is invalid or has expired."},
            status_code=401,
        )
    module = request.url.path.split("/")[3]
    fn = request.url.path.split("/")[4].replace(".php", "")
    if module == "credentials" and body.get("api_key_decrypt_password") != VALID_PWD:
        return JSONResponse({"success": "False", "message": "Decrypt password invalid."})
    if module in ("quotes", "invoices") and fn == "create":
        assert body["client_id"] == 1
        assert body["items"] == [{"name": "Setup", "qty": 2.0, "price": 150.0, "tax_id": "default"}]
        return JSONResponse({"success": "True", "count": "1", "data": [{"insert_id": 99}], "url": "https://example.com/secret"})
    if module == "ticket_replies" and fn == "create":
        assert body["ticket_reply_type"] in ("Internal", "Public")
        assert body["ticket_reply_time_worked"] == "00:15:00"
        return JSONResponse({"success": "True", "count": "1", "data": [{"insert_id": 99, "reply_type": body["ticket_reply_type"]}]})
    if module == "quote_items" and fn == "create":
        assert body["tax_id"] == "default"
    return JSONResponse(
        {"success": "True", "message": f"{module}/{fn} ok", "count": "1", "data": [{"insert_id": 99}]}
    )


async def _post(request: Request) -> JSONResponse:
    # any POST function that is not create (update/delete/resolve/archive)
    return await _create(request)


async def _health(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


routes = [
    Route("/health", _health),
    Route("/api/v1/{module}/read.php", _read, methods=["GET"]),
    Route("/api/v1/{module}/create.php", _create, methods=["POST"]),
    Route("/api/v1/{module}/{fn}.php", _post, methods=["POST"]),
]

app = Starlette(routes=routes)
