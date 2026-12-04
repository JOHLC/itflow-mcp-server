"""Async ITFlow v1 client. Authentication uses X-API-Key, never the URL."""
from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from .config import Config

_RESERVED = {"api_key", "api_key_decrypt_password"}


class ITFlowError(RuntimeError):
    """A failed or unconfirmed ITFlow operation."""

    def __init__(self, message: str, *, http_status: int | None = None):
        super().__init__(message)
        self.http_status = http_status


class ITFlowClient:
    def __init__(self, config: Config):
        config.require_itflow()
        self._config = config
        self._client = httpx.AsyncClient(
            base_url=config.api_base,
            timeout=httpx.Timeout(config.timeout_seconds),
            verify=config.verify_ssl,
            follow_redirects=False,
            trust_env=False,
            headers={"Accept": "application/json"},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "ITFlowClient":
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.aclose()

    @staticmethod
    def _fields(values: dict[str, Any] | None, *, keep_empty: bool = False) -> dict[str, Any]:
        if values and _RESERVED.intersection(values):
            raise ITFlowError("Authentication fields cannot be supplied by callers.")
        return {k: v for k, v in (values or {}).items() if v is not None and (keep_empty or v != "")}

    @staticmethod
    def _path(module: str, function: str) -> str:
        if not all(re.fullmatch(r"[a-z_]+", part) for part in (module, function)):
            raise ITFlowError("Invalid API endpoint.")
        if module in ("credentials", "software_keys") or function == "delete":
            raise ITFlowError("This endpoint is disabled.")
        return f"/{module}/{function}.php"

    async def read(self, module: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = self._fields(params)
        if "limit" in query and (type(query["limit"]) is not int or not 1 <= query["limit"] <= 100):
            raise ITFlowError("limit must be an integer between 1 and 100.")
        if "offset" in query and (type(query["offset"]) is not int or query["offset"] < 0):
            raise ITFlowError("offset must be a nonnegative integer.")
        return await self._request("GET", self._path(module, "read"), query=query)

    async def post(self, module: str, function: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self._request("POST", self._path(module, function), json_body=self._fields(data, keep_empty=True))

    async def _request(self, method: str, path: str, *, query=None, json_body=None) -> dict[str, Any]:
        # A write may have committed before a timeout or 5xx; never replay it.
        attempts = self._config.max_retries + 1 if method == "GET" else 1
        for attempt in range(1, attempts + 1):
            try:
                response = await self._client.request(
                    method, path, params=query, json=json_body,
                    headers={"X-API-Key": self._config.itflow_api_key},
                )
            except httpx.HTTPError:
                if attempt < attempts:
                    await asyncio.sleep(0.5 * attempt)
                    continue
                message = ("ITFlow write outcome unknown. Verify the record before retrying."
                           if method == "POST" else "ITFlow transport request failed.")
                raise ITFlowError(message) from None

            status = response.status_code
            if status in (429, 500, 502, 503, 504) and attempt < attempts:
                await asyncio.sleep(0.5 * attempt)
                continue
            if status == 401:
                raise ITFlowError("ITFlow rejected the API key (HTTP 401).", http_status=status)
            if not 200 <= status < 300:
                message = f"ITFlow returned HTTP {status}."
                if method == "POST" and (status >= 500 or 300 <= status < 400):
                    message += " Write outcome unknown; verify before retrying."
                raise ITFlowError(message, http_status=status)
            try:
                payload = response.json()
            except ValueError:
                raise ITFlowError("Non-JSON response from ITFlow; verify any write before retrying.") from None
            if not isinstance(payload, dict):
                raise ITFlowError("Unexpected ITFlow response; verify any write before retrying.")
            success = str(payload.get("success", "")).lower()
            if success == "false":
                message = payload.get("message")
                if isinstance(message, str) and message.startswith("No resource"):
                    raise ITFlowError("No resource matched the request.", http_status=status)
                raise ITFlowError("ITFlow reported failure. Check the record and API permissions.", http_status=status)
            if success != "true":
                raise ITFlowError("ITFlow did not confirm success; verify any write before retrying.")
            return payload
        raise ITFlowError("ITFlow request failed.")
