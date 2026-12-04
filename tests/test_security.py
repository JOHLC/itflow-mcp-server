from dataclasses import replace
import pytest
from itflow_mcp_server.config import Config, ConfigError
from itflow_mcp_server.server import _filter_response

BASE = Config(itflow_base_url="https://example.com", itflow_api_key="test-secret")

def test_secret_repr():
    assert "test-secret" not in repr(BASE)

@pytest.mark.parametrize("changes", [
    {"tool_permissions": ("delete",)},
    {"tool_permissions": ("read", "write")},
    {"timeout_seconds": float("nan")},
    {"max_retries": -1},
])
def test_invalid_config(changes):
    with pytest.raises(ConfigError):
        replace(BASE, **changes)

@pytest.mark.parametrize("changes", [
    {"itflow_base_url": "http://example.com"},
    {"verify_ssl": False},
    {"itflow_base_url": "https://user:password@example.com"},
])
def test_insecure_upstream(changes):
    with pytest.raises(ConfigError):
        replace(BASE, **changes).require_itflow()

def test_short_bearer():
    with pytest.raises(ConfigError):
        replace(BASE, mcp_api_key="short").require_mcp_key()

def test_nested_response_filter():
    assert _filter_response({"data": [{"ticket_id": 2, "ticket_url_key": "secret", "password": "secret"}]}) == {"data": [{"ticket_id": 2}]}
