from __future__ import annotations

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from hancock.api.app import app
from hancock.api.auth import RateLimiter, rate_limiter
from hancock.config import get_settings
from hancock.tools.nmap_wrapper import run_nmap


class _FakeBackend:
    async def health(self) -> dict[str, object]:
        return {"ok": True, "backend": "fake"}

    async def chat(self, messages, model=None, temperature=0.2) -> str:
        return f"mock:{messages[-1]['content'][:40]}"


@pytest.fixture(autouse=True)
def _stub_backend(monkeypatch):
    rate_limiter.reset()
    get_settings.cache_clear()
    monkeypatch.setattr("hancock.api.routes.get_backend", lambda *a, **kw: _FakeBackend())
    yield
    rate_limiter.reset()
    get_settings.cache_clear()


def test_chat_and_ask_endpoints():
    client = TestClient(app)

    r_missing = client.post("/v1/chat", json={"mode": "soc"})
    assert r_missing.status_code == 400

    r_msg = client.post("/v1/chat", json={"message": "check alert", "mode": "soc"})
    assert r_msg.status_code == 200
    assert r_msg.json()["mode"] == "soc"
    assert r_msg.json()["response"].startswith("mock:")

    r_msgs = client.post(
        "/v1/chat",
        json={"messages": [{"role": "user", "content": "hello"}], "mode": "ciso"},
    )
    assert r_msgs.status_code == 200
    assert r_msgs.json()["mode"] == "ciso"

    r_ask = client.post("/v1/ask", json={"question": "what is PICERL?", "mode": "auto"})
    assert r_ask.status_code == 200
    assert r_ask.json()["mode"] == "auto"


@pytest.mark.parametrize(
    ("path", "payload", "expected_mode"),
    [
        ("/v1/triage", {"alert": "SSH brute force", "context": "prod"}, "soc"),
        ("/v1/hunt", {"hypothesis": "lateral movement", "platform": "splunk"}, "soc"),
        ("/v1/respond", {"incident": "ransomware host"}, "soc"),
        ("/v1/code", {"prompt": "parse pcap", "language": "python"}, "code"),
        ("/v1/ciso", {"question": "board risk summary"}, "ciso"),
        ("/v1/sigma", {"description": "suspicious powershell", "logsource": "windows"}, "sigma"),
        ("/v1/yara", {"description": "cobalt strike beacon", "sample_hints": "mz"}, "yara"),
        ("/v1/ioc", {"indicator": "192.0.2.55"}, "ioc"),
    ],
)
def test_specialized_v1_endpoints(path, payload, expected_mode):
    client = TestClient(app)
    resp = client.post(path, json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == expected_mode
    assert body["response"].startswith("mock:")


def test_webhook_hmac_verification(monkeypatch):
    monkeypatch.setenv("HANCOCK_WEBHOOK_SECRET", "top-secret-key")
    get_settings.cache_clear()
    client = TestClient(app)

    payload = json.dumps({"alert": "suspicious login", "source": "siem"}).encode()
    bad = client.post(
        "/v1/webhook",
        content=payload,
        headers={"Content-Type": "application/json", "X-Hancock-Signature": "sha256=bad"},
    )
    assert bad.status_code == 401

    sig = "sha256=" + hmac.new(b"top-secret-key", payload, hashlib.sha256).hexdigest()
    ok = client.post(
        "/v1/webhook",
        content=payload,
        headers={"Content-Type": "application/json", "X-Hancock-Signature": sig},
    )
    assert ok.status_code == 200
    assert ok.json()["mode"] == "soc"


def test_nmap_rejects_leading_dash_and_nonpositive_timeout():
    with pytest.raises(ValueError, match="invalid or missing target"):
        run_nmap("--script=vuln")
    with pytest.raises(ValueError, match="invalid or missing target"):
        run_nmap("-oN")
    with pytest.raises(ValueError, match="timeout"):
        run_nmap("127.0.0.1", timeout=0)


def test_rate_limiter_enforces_limit():
    limiter = RateLimiter()
    limiter.check("10.0.0.1", limit=2, window_s=60.0)
    limiter.check("10.0.0.1", limit=2, window_s=60.0)
    with pytest.raises(Exception) as exc_info:
        limiter.check("10.0.0.1", limit=2, window_s=60.0)
    assert getattr(exc_info.value, "status_code", None) == 429
