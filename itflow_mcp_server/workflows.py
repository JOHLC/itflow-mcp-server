"""Typed billing lines and fail-closed workflow preconditions."""
from __future__ import annotations

import math
import re
from datetime import date
from typing import Literal, Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .itflow import ITFlowClient, ITFlowError

TaxId = Annotated[int, Field(ge=0)] | Literal["default"]


class BillingLine(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    product_id: Annotated[int, Field(gt=0)] | None = None
    name: Annotated[str, Field(min_length=1, max_length=200)] | None = None
    description: str | None = None
    qty: Annotated[float, Field(gt=0)] = 1
    price: float | None = None
    tax_id: TaxId | None = None
    frequency: Literal["once", "month", "quarter", "year"] | None = None

    @model_validator(mode="after")
    def required_line_fields(self):
        if self.product_id is None and (not self.name or not self.name.strip() or self.price is None):
            raise ValueError("Supply a product_id or a nonblank name and explicit price.")
        return self


BillingLines = Annotated[list[BillingLine], Field(max_length=100)]


def _fail(message):
    raise ITFlowError(message)


def _one_of(args, *names):
    if sum(name in args for name in names) != 1:
        _fail("Supply exactly one of: " + ", ".join(names))


def validate(module, action, args):
    """Validate fields before any request. Return a new wire payload."""
    args = dict(args)
    for key, value in args.items():
        if key == "tax_id" and value == "default":
            continue
        if key.endswith("_id") or key in ("item_id", "category_id"):
            if type(value) is not int or value < 0:
                _fail(f"{key} must be a nonnegative integer.")
            if value == 0 and key in ("ticket_id", "asset_id", "ticket_reply_id", "quote_id",
                                       "invoice_id", "item_id", "task_id", "project_id", "kb_article_id",
                                       "asset_note_id"):
                _fail(f"{key} must be positive.")
        if isinstance(value, float) and not math.isfinite(value):
            _fail(f"{key} must be finite.")
    for key in ("date", "due", "expire", "project_start", "project_due"):
        if key in args and args[key]:
            try:
                if date.fromisoformat(args[key]).isoformat() != args[key]:
                    raise ValueError()
            except ValueError:
                _fail(f"{key} must be YYYY-MM-DD.")
    for key in ("qty", "discount", "task_completion_estimate", "project_budget_hours", "item_order"):
        if key in args and (args[key] < 0 or key == "qty" and args[key] == 0):
            _fail(f"Invalid {key}.")
    for key in ("ticket_billable", "completed", "include_archived", "published", "archived"):
        if key in args and args[key] not in (0, 1):
            _fail(f"{key} must be 0 or 1.")
    for key, choices in (
        ("ticket_priority", ("Low", "Medium", "High", "Urgent")),
        ("frequency", ("once", "month", "quarter", "year")),
        ("type", ("Internal", "Public", "Client")),
        ("visibility", ("agents", "clients", "public")),
        ("kb_article_review_months", (0, 3, 6, 12, 24)),
    ):
        if key in args and args[key] not in choices:
            _fail(f"Invalid {key}.")
    if "ticket_reply_time_worked" in args and not re.fullmatch(r"[0-9]{1,3}:[0-5][0-9]:[0-5][0-9]", args["ticket_reply_time_worked"]):
        _fail("Time worked must be HH:MM:SS.")
    for key in ("ticket_subject", "ticket_reply", "asset_note", "asset_note_type",
                "project_name", "task_name", "kb_article_title", "name"):
        if key in args and not args[key].strip():
            _fail(f"{key} cannot be blank.")
    for key, maximum in (("task_name", 255), ("name", 200), ("kb_article_title", 200),
                         ("kb_article_summary", 255), ("ticket_subject", 500)):
        if key in args and len(args[key]) > maximum:
            _fail(f"{key} exceeds {maximum} characters.")
    if action == "read":
        filters = {"quote_items": ("quote_id", "item_id"), "invoice_items": ("invoice_id", "item_id"),
                   "asset_notes": ("asset_id", "asset_note_id"), "tasks": ("ticket_id", "task_id")}
        if module in filters:
            _one_of(args, *filters[module])
        return args
    if module in ("quotes", "invoices", "quote_items", "invoice_items", "tickets",
                  "ticket_replies", "asset_notes", "tasks") and args.get("client_id", 0) <= 0:
        # Legacy ticket create/resolve callers must now identify the client explicitly.
        _fail("An explicit positive client_id is required.")
    if module in ("quotes", "invoices") and action == "create" and "items" in args:
        lines = [BillingLine.model_validate(line) for line in args["items"]]
        if len(lines) > 100:
            _fail("At most 100 billing lines.")
        if module == "invoices" and any(line.frequency is not None for line in lines):
            _fail("Frequency is supported only on quote lines.")
        args["items"] = [line.model_dump(exclude_none=True) for line in lines]
    if module == "quote_items" and action == "create":
        if not args.get("product_id") and (not args.get("name") or "price" not in args):
            _fail("Supply product_id or a name and price.")
    if action == "update":
        identifier_fields = {"client_id", "quote_id", "invoice_id", "item_id", "ticket_id",
                             "ticket_reply_id", "project_id", "task_id", "kb_article_id"}
        if not any(key not in identifier_fields for key in args):
            _fail("Supply at least one field to update.")
    if module == "ticket_replies":
        args["ticket_reply_type"] = "Public" if action == "create_public" else "Internal"
    if module == "kb_articles":
        if "kb_article_content" in args and "kb_article_markdown" in args:
            _fail("Supply HTML or Markdown, not both.")
        if action == "create":
            args["kb_article_visibility"] = "agents"
            args["kb_article_published"] = 0
    return args


async def _record(client: ITFlowClient, module, id_field, record_id):
    payload = await client.read(module, {id_field: record_id, "limit": 1})
    rows = payload.get("data")
    if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
            or str(rows[0].get(id_field)) != str(record_id)):
        _fail("Unable to verify the exact parent record.")
    return rows[0]


async def preflight(client: ITFlowClient, module, action, args):
    """Check parent ownership and state before sensitive mutations.

    ITFlow RBAC remains authoritative; read-before-write is not atomic.
    """
    if action == "read":
        return
    if module in ("quotes", "invoices", "quote_items", "invoice_items"):
        kind = "quote" if module.startswith("quote") else "invoice"
        if module == kind + "s" and action == "create":
            return
        key = kind + "_id"
        row = await _record(client, kind + "s", key, args[key])
        if str(row.get(kind + "_client_id")) != str(args["client_id"]) or row.get(kind + "_status") != "Draft":
            _fail("Only a draft belonging to the specified client can be edited.")
        if module.endswith("_items") and action == "update":
            line = await _record(client, module, "item_id", args["item_id"])
            if str(line.get("item_" + kind + "_id")) != str(args[key]):
                _fail("Line item does not belong to the specified draft.")
    elif module == "ticket_replies" and action == "update":
        row = await _record(client, module, "ticket_reply_id", args["ticket_reply_id"])
        if (row.get("ticket_reply_type") != "Internal"
                or str(row.get("ticket_reply_ticket_id")) != str(args["ticket_id"])
                or str(row.get("ticket_client_id")) != str(args["client_id"])):
            _fail("Only internal notes on the specified ticket and client can be edited.")
    elif module == "kb_articles" and action == "update":
        row = await _record(client, module, "kb_article_id", args["kb_article_id"])
        if ("kb_article_published_at" not in row or row["kb_article_published_at"] is not None
                or row.get("kb_article_visibility") != "agents" or row.get("kb_article_archived_at")):
            _fail("Only active, unpublished agent-only articles can be edited.")


async def billing_readback(client: ITFlowClient, module, action, args, payload):
    """Read authoritative totals after a write; never replay or label it failed."""
    if action == "read" or module not in ("quotes", "invoices", "quote_items", "invoice_items"):
        return payload
    kind = "quote" if module.startswith("quote") else "invoice"
    key = kind + "_id"
    try:
        doc_id = args.get(key)
        if not doc_id:
            doc_id = int(payload["data"][0]["insert_id"])
        row = await _record(client, kind + "s", key, doc_id)
        if str(row.get(kind + "_client_id")) != str(args["client_id"]):
            _fail("Readback client mismatch.")
        # Do not disclose the entire record via a write-only tool. Return only identifiers and totals.
        fields = {key, kind + "_client_id", kind + "_status", kind + "_amount",
                  kind + "_subtotal", kind + "_tax", kind + "_discount_amount", kind + "_currency_code"}
        payload["verification"] = {"ok": True, key: doc_id,
                                   "record": {k: v for k, v in row.items() if k in fields}}
    except (ITFlowError, KeyError, ValueError, TypeError, IndexError):
        payload["verification"] = {"ok": False, "message": "Write reported success; totals could not be verified. Do not retry the write."}
    return payload
