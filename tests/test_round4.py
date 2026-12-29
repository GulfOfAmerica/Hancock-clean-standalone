from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from hancock.api import routes
from hancock.api.auth import rate_limiter
from hancock.cli import main
from hancock.config import get_settings


class _FakeBackend:
    async def health(self) -> dict[str, object]:
        return {"ok": True, "backend": "fake"}

    async def chat(self, messages, model=None, temperature=0.2) -> str:
        return "mock answer"


class _BrokenBackend(_FakeBackend):
    async def chat(self, messages, model=None, temperature=0.2) -> str:
        raise httpx.ConnectError("All connection attempts failed")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    rate_limiter.reset()
    get_settings.cache_clear()
    monkeypatch.delenv("HANCOCK_PORT", raising=False)
    monkeypatch.delenv("HANCOCK_LLM_BACKEND", raising=False)
    yield
    rate_limiter.reset()
    get_settings.cache_clear()


# --- CLI: backend failures -------------------------------------------------


def test_cli_ask_backend_failure_is_clean_error(monkeypatch, capsys):
    monkeypatch.setattr("hancock.cli.get_backend", lambda *a, **k: _BrokenBackend())
    assert main(["--ask", "hello"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "ollama backend request failed" in captured.err
    assert "All connection attempts failed" in captured.err
    assert "Traceback" not in captured.err


# --- CLI: --json -----------------------------------------------------------


def test_cli_ask_json_output(monkeypatch, capsys):
    monkeypatch.setattr("hancock.cli.get_backend", lambda *a, **k: _FakeBackend())
    assert main(["--ask", "hello", "--mode", "SOC", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"mode": "soc", "response": "mock answer"}


def test_cli_ask_plain_output_unchanged(monkeypatch, capsys):
    monkeypatch.setattr("hancock.cli.get_backend", lambda *a, **k: _FakeBackend())
    assert main(["--ask", "hello"]) == 0
    assert capsys.readouterr().out == "mock answer\n"


def test_cli_json_requires_ask(capsys):
    assert main(["--json"]) == 2
    assert "--json requires --ask" in capsys.readouterr().err


# --- CLI: port and configuration validation --------------------------------


@pytest.mark.parametrize("port", ["0", "-1", "65536", "70000"])
def test_cli_server_rejects_out_of_range_port(monkeypatch, capsys, port):
    def _boom(*a, **k):  # uvicorn must never be reached
        raise AssertionError("uvicorn.run should not be called")

    monkeypatch.setattr("hancock.cli.uvicorn.run", _boom)
    assert main(["--server", f"--port={port}"]) == 2
    assert "--port must be between 1 and 65535" in capsys.readouterr().err


def test_cli_server_rejects_out_of_range_env_port(monkeypatch, capsys):
    monkeypatch.setenv("HANCOCK_PORT", "70000")
    get_settings.cache_clear()
    monkeypatch.setattr(
        "hancock.cli.uvicorn.run", lambda *a, **k: pytest.fail("uvicorn.run should not be called")
    )
    assert main(["--server"]) == 2
    assert "HANCOCK_PORT must be between 1 and 65535" in capsys.readouterr().err


def test_cli_server_accepts_valid_port(monkeypatch):
    seen = {}
    monkeypatch.setattr("hancock.cli.uvicorn.run", lambda *a, **k: seen.update(k))
    assert main(["--server", "--port", "65535"]) == 0
    assert seen["port"] == 65535


def test_cli_invalid_configuration_is_clean_error(monkeypatch, capsys):
    monkeypatch.setenv("HANCOCK_LLM_BACKEND", "bogus")
    get_settings.cache_clear()
    assert main(["--ask", "hello"]) == 2
    err = capsys.readouterr().err
    assert "invalid configuration" in err
    assert "HANCOCK_LLM_BACKEND" in err
    assert "Traceback" not in err


# --- API: webhook notification delivery ------------------------------------


def _webhook_client(monkeypatch, slack: str = "", teams: str = "") -> TestClient:
    monkeypatch.setenv("HANCOCK_API_KEY", "")
    monkeypatch.setenv("HANCOCK_WEBHOOK_SECRET", "")
    monkeypatch.setenv("HANCOCK_SLACK_WEBHOOK", slack)
    monkeypatch.setenv("HANCOCK_TEAMS_WEBHOOK", teams)
    get_settings.cache_clear()
    monkeypatch.setattr(routes, "get_backend", lambda *a, **k: _FakeBackend())
    from hancock.api.app import create_app

    return TestClient(create_app(), raise_server_exceptions=False)


def test_webhook_survives_unreachable_notification_target(monkeypatch):
    client = _webhook_client(monkeypatch, slack="http://127.0.0.1:9/slack")
    r = client.post("/v1/webhook", json={"alert": "suspicious login"})
    assert r.status_code == 200
    assert r.json() == {"mode": "soc", "response": "mock answer"}


def test_webhook_survives_rejected_notification(monkeypatch):
    client = _webhook_client(monkeypatch, teams="https://teams.example.invalid/hook")

    class _Resp:
        status_code = 500

    class _FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None):
            return _Resp()

    monkeypatch.setattr(routes.httpx, "AsyncClient", _FakeClient)
    r = client.post("/v1/webhook", json={"alert": {"id": 1}})
    assert r.status_code == 200
    assert r.json()["response"] == "mock answer"


def test_notify_reports_delivery_status(monkeypatch):
    import asyncio

    calls = []

    class _Resp:
        def __init__(self, status):
            self.status_code = status

    class _FakeClient:
        status = 200

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None):
            calls.append(url)
            return _Resp(self.status)

    monkeypatch.setattr(routes.httpx, "AsyncClient", _FakeClient)
    assert asyncio.run(routes._notify("", {"text": "x"})) is False
    assert calls == []
    assert asyncio.run(routes._notify("https://hooks.example.invalid/x", {"text": "x"})) is True
    _FakeClient.status = 404
    assert asyncio.run(routes._notify("https://hooks.example.invalid/x", {"text": "x"})) is False
