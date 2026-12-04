import pytest
from unittest.mock import AsyncMock
from itflow_mcp_server.itflow import ITFlowError
from itflow_mcp_server.specs import all_functions
from itflow_mcp_server.workflows import BillingLine, validate, preflight, billing_readback

def test_registered_tools_and_aliases():
    tools = {(m.name, f.name): f for m, f in all_functions()}
    assert tools["ticket_replies", "create_public"].endpoint == "create"
    assert ("quotes", "create") in tools and ("invoice_items", "update") in tools
    assert ("kb_articles", "update") in tools
    assert len(tools) == len(all_functions())

def test_reply_types():
    fields = {"client_id": 1, "ticket_id": 2, "ticket_reply": "Note", "ticket_reply_time_worked": "00:15:00"}
    assert validate("ticket_replies", "create", fields)["ticket_reply_type"] == "Internal"
    assert validate("ticket_replies", "create_public", fields)["ticket_reply_type"] == "Public"
    with pytest.raises(ITFlowError):
        validate("ticket_replies", "create", {**fields, "ticket_reply_time_worked": "00:99:00"})

def test_billing_lines():
    args = validate("quotes", "create", {"client_id": 1, "items": [BillingLine(name="Setup", price=150, qty=2, tax_id="default")]})
    assert args["items"] == [{"name": "Setup", "qty": 2, "price": 150, "tax_id": "default"}]
    with pytest.raises(ValueError):
        BillingLine(name="Incomplete")
    with pytest.raises(ValueError):
        BillingLine(name="Invalid", price=1, qty=0)
    with pytest.raises(ITFlowError):
        validate("invoices", "create", {"client_id": 1, "items": [BillingLine(name="Monthly", price=1, frequency="month")]})

@pytest.mark.parametrize("module", ["quote_items", "invoice_items", "asset_notes", "tasks"])
def test_filter_required(module):
    with pytest.raises(ITFlowError):
        validate(module, "read", {})

async def test_draft_and_client_preflight():
    client = AsyncMock()
    args = {"client_id": 1, "quote_id": 4}
    client.read.return_value = {"data": [{"quote_id": "4", "quote_client_id": "1", "quote_status": "Sent"}]}
    with pytest.raises(ITFlowError):
        await preflight(client, "quotes", "update", args)
    client.read.return_value["data"][0]["quote_status"] = "Draft"
    await preflight(client, "quotes", "update", args)
    client.read.return_value["data"][0]["quote_client_id"] = "2"
    with pytest.raises(ITFlowError):
        await preflight(client, "quotes", "update", args)

async def test_line_parent_must_match():
    client = AsyncMock()
    client.read.side_effect = [{"data": [{"invoice_id": 4, "invoice_client_id": 1, "invoice_status": "Draft"}]},
                               {"data": [{"item_id": 6, "item_invoice_id": 5}]}]
    with pytest.raises(ITFlowError):
        await preflight(client, "invoice_items", "update", {"client_id": 1, "invoice_id": 4, "item_id": 6})

def test_kb_draft_only_and_no_publication():
    args = validate("kb_articles", "create", {"kb_article_title": "Test", "kb_article_markdown": "Body"})
    assert args["kb_article_visibility"] == "agents"
    assert args["kb_article_published"] == 0

async def test_kb_preflight():
    client = AsyncMock()
    client.read.return_value = {"data": [{"kb_article_id": 1, "kb_article_published_at": "2026-01-01", "kb_article_visibility": "agents"}]}
    with pytest.raises(ITFlowError):
        await preflight(client, "kb_articles", "update", {"kb_article_id": 1})

async def test_readback_failure_does_not_reverse_success():
    client = AsyncMock()
    client.read.side_effect = ITFlowError("Unavailable")
    result = await billing_readback(client, "quotes", "create", {"client_id": 1}, {"success": "True", "data": [{"insert_id": 7}]})
    assert result["success"] == "True" and not result["verification"]["ok"]



def test_default_tax_and_empty_update():
    assert validate("quote_items", "create", {"client_id": 1, "quote_id": 4, "name": "Setup", "price": 150, "tax_id": "default"})["tax_id"] == "default"
    with pytest.raises(ITFlowError):
        validate("quotes", "update", {"client_id": 1, "quote_id": 4})
