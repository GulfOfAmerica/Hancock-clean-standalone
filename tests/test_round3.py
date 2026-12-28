from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
import tomllib
from fastapi.testclient import TestClient

from hancock import __version__
from hancock.api.app import app
from hancock.api.auth import rate_limiter
from hancock.cli import main
from hancock.config import get_settings
from hancock.modes import VALID_MODES


class _FakeBackend:
    async def health(self) -> dict[str, object]:
        return {"ok": True, "backend": "fake"}

    async def chat(self, messages, model=None, temperature=0.2) -> str:
        return "mock"


@pytest.fixture(autouse=True)
def _stub(monkeypatch):
    rate_limiter.reset()
    get_settings.cache_clear()
    monkeypatch.setattr("hancock.api.routes.get_backend", lambda *a, **kw: _FakeBackend())
    yield
    rate_limiter.reset()
    get_settings.cache_clear()


def test_version_matches_release_and_pyproject():
    pyproject = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert __version__ == "1.1.0"
    assert pyproject["project"]["version"] == __version__


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "hancock 1.1.0"


def test_cli_list_modes(capsys):
    assert main(["--list-modes"]) == 0
    assert capsys.readouterr().out.split() == sorted(VALID_MODES)


def test_cli_blank_ask_rejected(capsys):
    assert main(["--ask", "   "]) == 2
    assert "must not be empty" in capsys.readouterr().err


def test_cli_unknown_mode_warns_and_falls_back(monkeypatch, capsys):
    monkeypatch.setattr("hancock.cli.get_backend", lambda *a, **kw: _FakeBackend())
    assert main(["--ask", "hello", "--mode", "nope"]) == 0
    captured = capsys.readouterr()
    assert "unknown mode 'nope'" in captured.err
    assert captured.out.strip() == "mock"


@pytest.mark.parametrize(
    ("path", "payload"),
    [
        ("/v1/ask", {"question": "   "}),
        ("/v1/triage", {"alert": ""}),
        ("/v1/hunt", {"hypothesis": "\n\t"}),
        ("/v1/respond", {"incident": " "}),
        ("/v1/code", {"prompt": ""}),
        ("/v1/ciso", {"question": "  "}),
        ("/v1/sigma", {"description": ""}),
        ("/v1/yara", {"description": " "}),
        ("/v1/ioc", {"indicator": ""}),
        ("/v1/chat", {"message": "   "}),
        ("/v1/webhook", {"alert": "  "}),
        ("/v1/webhook", {"alert": {}}),
    ],
)
def test_blank_required_text_rejected(path, payload):
    r = TestClient(app).post(path, json=payload)
    assert r.status_code == 422
    assert "empty" in r.text


def test_oversized_text_rejected():
    r = TestClient(app).post("/v1/ask", json={"question": "x" * 32_001})
    assert r.status_code == 422
    assert "32000-character limit" in r.text


@pytest.mark.parametrize("temperature", [-0.1, 2.5])
def test_chat_temperature_bounds(temperature):
    r = TestClient(app).post("/v1/chat", json={"message": "hi", "temperature": temperature})
    assert r.status_code == 422


def test_chat_messages_role_and_content_validation():
    client = TestClient(app)
    bad_role = client.post("/v1/chat", json={"messages": [{"role": "tool", "content": "hi"}]})
    assert bad_role.status_code == 422
    assert "role must be one of" in bad_role.text
    blank = client.post("/v1/chat", json={"messages": [{"role": "user", "content": " "}]})
    assert blank.status_code == 422
    ok = client.post("/v1/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    assert ok.status_code == 200


def test_valid_requests_still_succeed():
    client = TestClient(app)
    assert client.post("/v1/ask", json={"question": "what is PICERL?"}).status_code == 200
    assert client.post("/v1/webhook", json={"alert": {"id": 1}}).status_code == 200
    assert client.post("/v1/chat", json={"message": "hi", "temperature": 2}).status_code == 200


def _access_records(caplog):
    out = []
    for rec in caplog.records:
        if rec.name == "hancock.access":
            out.append(json.loads(rec.getMessage()))
    return out


def test_structured_access_log_includes_request_id(caplog, monkeypatch):
    monkeypatch.delenv("HANCOCK_ACCESS_LOG", raising=False)
    with caplog.at_level(logging.INFO, logger="hancock.access"):
        r = TestClient(app).get("/health", headers={"X-Request-ID": "abc-123"})
    assert r.status_code == 200
    records = _access_records(caplog)
    assert len(records) == 1
    rec = records[0]
    assert rec["request_id"] == "abc-123" == r.headers["X-Request-ID"]
    assert rec["method"] == "GET"
    assert rec["path"] == "/health"
    assert rec["status"] == 200
    assert isinstance(rec["duration_ms"], (int, float))


def test_access_log_records_error_status_without_body(caplog, monkeypatch):
    monkeypatch.delenv("HANCOCK_ACCESS_LOG", raising=False)
    with caplog.at_level(logging.INFO, logger="hancock.access"):
        r = TestClient(app).post("/v1/ask", json={"question": "secret-looking-text "})
    assert r.status_code == 200
    rec = _access_records(caplog)[0]
    assert rec["status"] == 200
    assert "secret-looking-text" not in json.dumps(rec)


def test_access_log_can_be_disabled(caplog, monkeypatch):
    monkeypatch.setenv("HANCOCK_ACCESS_LOG", "0")
    with caplog.at_level(logging.INFO, logger="hancock.access"):
        TestClient(app).get("/health")
    assert _access_records(caplog) == []
