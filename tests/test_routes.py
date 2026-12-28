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


def test_request_id_and_security_headers():
    client = TestClient(app)

    r_auto = client.get("/health")
    assert r_auto.status_code == 200
    auto_id = r_auto.headers.get("X-Request-ID")
    assert auto_id and len(auto_id) == 32
    assert r_auto.headers["X-Content-Type-Options"] == "nosniff"
    assert r_auto.headers["X-Frame-Options"] == "DENY"
    assert r_auto.headers["Referrer-Policy"] == "no-referrer"
    assert r_auto.headers["Cache-Control"] == "no-store"

    r_prop = client.get("/health", headers={"X-Request-ID": "req-abc.123_xyz"})
    assert r_prop.status_code == 200
    assert r_prop.headers["X-Request-ID"] == "req-abc.123_xyz"

    r_invalid = client.get("/health", headers={"X-Request-ID": "bad id with spaces!"})
    assert r_invalid.status_code == 200
    assert r_invalid.headers["X-Request-ID"] != "bad id with spaces!"
    assert len(r_invalid.headers["X-Request-ID"]) == 32


def test_readiness_endpoint_ready_and_degraded(monkeypatch):
    monkeypatch.setenv("HANCOCK_API_KEY", "test-secret")
    monkeypatch.setenv("HANCOCK_RATE_LIMIT", "42")
    monkeypatch.setattr("hancock.api.routes.shutil.which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)
    get_settings.cache_clear()

    client = TestClient(app)
    r_ok = client.get("/v1/readiness")
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["ready"] is True
    assert body["status"] == "ready"
    assert body["auth_configured"] is True
    assert body["rate_limit"] == {"limit": 42, "window_seconds": 60}
    assert body["backend"]["health"]["ok"] is True
    assert body["tools"]["nmap"]["available"] is True

    class _DegradedBackend(_FakeBackend):
        async def health(self) -> dict[str, object]:
            return {"ok": False, "backend": "fake", "error": "connection refused"}

    monkeypatch.setattr("hancock.api.routes.get_backend", lambda *a, **kw: _DegradedBackend())
    monkeypatch.setattr("hancock.api.routes.shutil.which", lambda _name: None)
    r_deg = client.get("/v1/readiness")
    assert r_deg.status_code == 200
    deg = r_deg.json()
    assert deg["ready"] is False
    assert deg["status"] == "degraded"
    assert deg["tools"]["nmap"]["available"] is False


def test_rate_limit_headers_and_429_retry_after(monkeypatch):
    monkeypatch.setenv("HANCOCK_RATE_LIMIT", "2")
    monkeypatch.setenv("HANCOCK_API_KEY", "secret-token")
    get_settings.cache_clear()
    client = TestClient(app)
    headers = {"Authorization": "Bearer secret-token"}

    r1 = client.post("/v1/ask", json={"question": "q1"}, headers=headers)
    assert r1.status_code == 200
    assert r1.headers["X-RateLimit-Limit"] == "2"
    assert r1.headers["X-RateLimit-Remaining"] == "1"
    assert r1.headers["X-RateLimit-Window"] == "60"

    r2 = client.post("/v1/ask", json={"question": "q2"}, headers=headers)
    assert r2.status_code == 200
    assert r2.headers["X-RateLimit-Remaining"] == "0"

    r3 = client.post("/v1/ask", json={"question": "q3"}, headers=headers)
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1
    assert r3.headers["X-RateLimit-Limit"] == "2"
    assert r3.headers["X-RateLimit-Remaining"] == "0"


def test_nmap_wrapper_edge_cases(monkeypatch):
    with pytest.raises(ValueError, match="flag not allowlisted"):
        run_nmap("127.0.0.1", extra_flags=["--script=vuln"])

    monkeypatch.setattr("hancock.tools.nmap_wrapper.shutil.which", lambda _name: None)
    with pytest.raises(RuntimeError, match="nmap binary not found"):
        run_nmap("127.0.0.1", extra_flags=["-sV", "-p80,443"])

    class _Proc:
        returncode = 1
        stdout = ""
        stderr = "permission denied"

    monkeypatch.setattr("hancock.tools.nmap_wrapper.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr("hancock.tools.nmap_wrapper.subprocess.run", lambda *a, **kw: _Proc())
    with pytest.raises(RuntimeError, match="nmap exited 1"):
        run_nmap("127.0.0.1", extra_flags=["-sT", "-p80"])
