import pytest
from pydantic import ValidationError
from apex.core.scope import Scope, OutOfScope
from apex.core.budget import ResourceBudget
from apex.config import Settings


def mk_scope(**kw):
    base = dict(allow_domains=["example.com"])
    base.update(kw)
    return Scope(**base)


def test_scope_rejects_negative_request_budget():
    with pytest.raises(ValueError):
        Scope(allow_domains=["example.com"], max_requests_per_target=-1)


def test_resource_budget_rejects_negative():
    with pytest.raises(ValueError):
        ResourceBudget(-1)


def test_resource_budget_zero_blocks_all_requests():
    b = ResourceBudget(0)
    with pytest.raises(OutOfScope):
        b.acquire("https://example.com/", "http")


def test_resource_budget_exact_limit_exhaustion():
    b = ResourceBudget(2)
    b.acquire("https://example.com/", "http")
    b.acquire("https://example.com/", "http")
    with pytest.raises(OutOfScope):
        b.acquire("https://example.com/", "http")


def test_settings_request_timeout_from_env(monkeypatch):
    monkeypatch.setenv("APEX_REQUEST_TIMEOUT", "3.5")
    s = Settings.from_env()
    assert s.request_timeout == 3.5


def test_settings_request_timeout_invalid(monkeypatch):
    monkeypatch.setenv("APEX_REQUEST_TIMEOUT", "-1")
    with pytest.raises(ValidationError):
        Settings.from_env()


def test_settings_request_timeout_default():
    s = Settings()
    assert s.request_timeout == 10.0
