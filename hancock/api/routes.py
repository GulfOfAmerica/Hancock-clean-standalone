from __future__ import annotations

import hashlib
import hmac
import logging
import shutil
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from hancock import __version__
from hancock.api.auth import DEFAULT_RATE_LIMIT_WINDOW_S, require_auth
from hancock.api.metrics import ERRORS, REQUESTS
from hancock.backends import get_backend
from hancock.config import get_settings
from hancock.modes import VALID_MODES, normalize_mode, system_prompt

router = APIRouter()

MAX_TEXT_CHARS = 32_000


def _non_blank(value: str | None, field: str) -> str | None:
    """Reject empty/whitespace-only text and oversized payloads with a clear message."""
    if value is None:
        return None
    if not value.strip():
        raise ValueError(f"{field} must not be empty or whitespace-only")
    if len(value) > MAX_TEXT_CHARS:
        raise ValueError(f"{field} exceeds the {MAX_TEXT_CHARS}-character limit")
    return value


def _check_messages(messages: list[dict[str, str]] | None) -> list[dict[str, str]] | None:
    if messages is None:
        return None
    allowed_roles = {"system", "user", "assistant"}
    for i, msg in enumerate(messages):
        role = msg.get("role")
        if role not in allowed_roles:
            raise ValueError(
                f"messages[{i}].role must be one of: " + ", ".join(sorted(allowed_roles))
            )
        content = msg.get("content")
        if content is None or not content.strip():
            raise ValueError(f"messages[{i}].content must not be empty or whitespace-only")
        if len(content) > MAX_TEXT_CHARS:
            raise ValueError(f"messages[{i}].content exceeds the {MAX_TEXT_CHARS}-character limit")
    return messages


class ChatBody(BaseModel):
    message: str | None = None
    messages: list[dict[str, str]] | None = None
    mode: str = "auto"
    model: str | None = None
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)

    @field_validator("message")
    @classmethod
    def _v_message(cls, v: str | None) -> str | None:
        return _non_blank(v, "message")

    @field_validator("messages")
    @classmethod
    def _v_messages(cls, v: list[dict[str, str]] | None) -> list[dict[str, str]] | None:
        return _check_messages(v)


class _RequiredText(BaseModel):
    """Mixin: every required str field must be non-blank and within MAX_TEXT_CHARS."""

    @field_validator("*", mode="after")
    @classmethod
    def _v_required_text(cls, v: Any, info) -> Any:
        field = cls.model_fields.get(info.field_name)
        if isinstance(v, str) and field is not None and field.is_required():
            return _non_blank(v, info.field_name)
        return v


class AskBody(_RequiredText):
    question: str
    mode: str = "auto"
    model: str | None = None


class TriageBody(_RequiredText):
    alert: str
    context: str | None = None


class HuntBody(_RequiredText):
    hypothesis: str
    platform: str = Field(default="splunk", description="splunk|elastic|sentinel")


class RespondBody(_RequiredText):
    incident: str


class CodeBody(_RequiredText):
    prompt: str
    language: str = "python"


class CisoBody(_RequiredText):
    question: str


class SigmaBody(_RequiredText):
    description: str
    logsource: str | None = None


class YaraBody(_RequiredText):
    description: str
    sample_hints: str | None = None


class IocBody(_RequiredText):
    indicator: str


class WebhookBody(BaseModel):
    alert: str | dict[str, Any]
    source: str | None = None

    @field_validator("alert")
    @classmethod
    def _v_alert(cls, v: str | dict[str, Any]) -> str | dict[str, Any]:
        if isinstance(v, str):
            _non_blank(v, "alert")
        elif not v:
            raise ValueError("alert must not be an empty object")
        return v


async def _complete(mode: str, user_text: str, *, model: str | None = None, temperature: float = 0.2) -> str:
    backend = get_backend()
    messages = [
        {"role": "system", "content": system_prompt(mode)},
        {"role": "user", "content": user_text},
    ]
    return await backend.chat(messages, model=model, temperature=temperature)


@router.get("/health")
async def health() -> dict[str, Any]:
    settings = get_settings()
    backend = get_backend(settings)
    bhealth = await backend.health()
    return {
        "status": "ok",
        "service": "hancock",
        "version": __version__,
        "backend": settings.hancock_llm_backend,
        "backend_health": bhealth,
        "modes": sorted(VALID_MODES),
        "endpoints": [
            "/v1/chat", "/v1/ask", "/v1/triage", "/v1/hunt", "/v1/respond",
            "/v1/code", "/v1/ciso", "/v1/sigma", "/v1/yara", "/v1/ioc", "/v1/webhook",
            "/v1/readiness",
        ],
    }

@router.get("/v1/readiness")
async def readiness() -> dict[str, Any]:
    settings = get_settings()
    backend = get_backend(settings)
    bhealth = await backend.health()
    ready = bool(bhealth.get("ok"))
    return {
        "ready": ready,
        "status": "ready" if ready else "degraded",
        "service": "hancock",
        "version": __version__,
        "auth_configured": bool((settings.hancock_api_key or "").strip()),
        "webhook_signature_configured": bool((settings.hancock_webhook_secret or "").strip()),
        "rate_limit": {
            "limit": settings.hancock_rate_limit,
            "window_seconds": int(DEFAULT_RATE_LIMIT_WINDOW_S),
        },
        "backend": {
            "name": settings.hancock_llm_backend,
            "health": bhealth,
        },
        "tools": {
            "nmap": {"available": shutil.which("nmap") is not None},
        },
    }



@router.post("/v1/chat", dependencies=[Depends(require_auth)])
async def chat(body: ChatBody) -> dict[str, Any]:
    mode = normalize_mode(body.mode)
    REQUESTS.labels("/v1/chat", mode).inc()
    try:
        if body.messages:
            msgs = list(body.messages)
            if not msgs or msgs[0].get("role") != "system":
                msgs = [{"role": "system", "content": system_prompt(mode)}, *msgs]
            text = await get_backend().chat(msgs, model=body.model, temperature=body.temperature)
        else:
            if not body.message:
                raise HTTPException(400, "message or messages required")
            text = await _complete(mode, body.message, model=body.model, temperature=body.temperature)
        return {"mode": mode, "response": text}
    except HTTPException:
        raise
    except Exception as exc:
        ERRORS.labels("/v1/chat").inc()
        raise HTTPException(502, f"backend error: {exc}") from exc


@router.post("/v1/ask", dependencies=[Depends(require_auth)])
async def ask(body: AskBody) -> dict[str, Any]:
    mode = normalize_mode(body.mode)
    REQUESTS.labels("/v1/ask", mode).inc()
    try:
        text = await _complete(mode, body.question, model=body.model)
        return {"mode": mode, "response": text}
    except Exception as exc:
        ERRORS.labels("/v1/ask").inc()
        raise HTTPException(502, f"backend error: {exc}") from exc


@router.post("/v1/triage", dependencies=[Depends(require_auth)])
async def triage(body: TriageBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/triage", "soc").inc()
    prompt = (
        "Triage this SIEM/EDR alert. Return severity, MITRE ATT&CK mapping, verdict "
        "(TP/FP/Benign), and containment steps.\n\n"
        f"ALERT:\n{body.alert}\n"
        + (f"\nCONTEXT:\n{body.context}" if body.context else "")
    )
    try:
        return {"mode": "soc", "response": await _complete("soc", prompt)}
    except Exception as exc:
        ERRORS.labels("/v1/triage").inc()
        raise HTTPException(502, str(exc)) from exc


@router.post("/v1/hunt", dependencies=[Depends(require_auth)])
async def hunt(body: HuntBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/hunt", "soc").inc()
    prompt = (
        f"Generate threat-hunting queries for platform={body.platform}. "
        f"Hypothesis:\n{body.hypothesis}\nInclude MITRE mapping and false-positive notes."
    )
    try:
        return {"mode": "soc", "platform": body.platform, "response": await _complete("soc", prompt)}
    except Exception as exc:
        ERRORS.labels("/v1/hunt").inc()
        raise HTTPException(502, str(exc)) from exc


@router.post("/v1/respond", dependencies=[Depends(require_auth)])
async def respond(body: RespondBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/respond", "soc").inc()
    prompt = (
        "Produce a PICERL incident response playbook (Prepare, Identify, Contain, "
        f"Eradicate, Recover, Lessons Learned) for:\n{body.incident}"
    )
    try:
        return {"mode": "soc", "response": await _complete("soc", prompt)}
    except Exception as exc:
        ERRORS.labels("/v1/respond").inc()
        raise HTTPException(502, str(exc)) from exc


@router.post("/v1/code", dependencies=[Depends(require_auth)])
async def code(body: CodeBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/code", "code").inc()
    settings = get_settings()
    if settings.hancock_llm_backend == "ollama":
        model = settings.ollama_coder_model
    elif settings.hancock_llm_backend == "nvidia":
        model = settings.hancock_coder_model
    else:
        model = settings.openai_coder_model
    prompt = (
        f"Write {body.language} security code for the following. "
        f"Authorized research only; add warnings.\n\n{body.prompt}"
    )
    try:
        return {"mode": "code", "response": await _complete("code", prompt, model=model)}
    except Exception as exc:
        ERRORS.labels("/v1/code").inc()
        raise HTTPException(502, str(exc)) from exc


@router.post("/v1/ciso", dependencies=[Depends(require_auth)])
async def ciso(body: CisoBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/ciso", "ciso").inc()
    try:
        return {"mode": "ciso", "response": await _complete("ciso", body.question)}
    except Exception as exc:
        ERRORS.labels("/v1/ciso").inc()
        raise HTTPException(502, str(exc)) from exc


@router.post("/v1/sigma", dependencies=[Depends(require_auth)])
async def sigma(body: SigmaBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/sigma", "sigma").inc()
    prompt = f"Author a Sigma rule for:\n{body.description}"
    if body.logsource:
        prompt += f"\nPreferred logsource: {body.logsource}"
    try:
        return {"mode": "sigma", "response": await _complete("sigma", prompt)}
    except Exception as exc:
        ERRORS.labels("/v1/sigma").inc()
        raise HTTPException(502, str(exc)) from exc


@router.post("/v1/yara", dependencies=[Depends(require_auth)])
async def yara(body: YaraBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/yara", "yara").inc()
    prompt = f"Author a YARA rule for:\n{body.description}"
    if body.sample_hints:
        prompt += f"\nHints:\n{body.sample_hints}"
    try:
        return {"mode": "yara", "response": await _complete("yara", prompt)}
    except Exception as exc:
        ERRORS.labels("/v1/yara").inc()
        raise HTTPException(502, str(exc)) from exc


@router.post("/v1/ioc", dependencies=[Depends(require_auth)])
async def ioc(body: IocBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/ioc", "ioc").inc()
    prompt = f"Enrich this IOC and return a structured threat intel report:\n{body.indicator}"
    try:
        return {"mode": "ioc", "response": await _complete("ioc", prompt)}
    except Exception as exc:
        ERRORS.labels("/v1/ioc").inc()
        raise HTTPException(502, str(exc)) from exc


notify_logger = logging.getLogger("hancock.webhook")


async def _notify(url: str, payload: dict[str, Any]) -> bool:
    """Best-effort delivery of a triage notification.

    Returns True when the notification was delivered (2xx) and False otherwise.
    Failures are logged without the destination URL, which may embed a secret token.
    """
    if not url:
        return False
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(url, json=payload)
    except httpx.HTTPError as exc:
        notify_logger.warning("webhook notification failed: %s", exc.__class__.__name__)
        return False
    if r.status_code >= 400:
        notify_logger.warning("webhook notification rejected with HTTP %s", r.status_code)
        return False
    return True


@router.post("/v1/webhook", dependencies=[Depends(require_auth)])
async def webhook(request: Request, body: WebhookBody) -> dict[str, Any]:
    REQUESTS.labels("/v1/webhook", "soc").inc()
    settings = get_settings()
    secret = (settings.hancock_webhook_secret or "").strip()
    if secret:
        sig = request.headers.get("X-Hancock-Signature", "")
        raw = await request.body()
        expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise HTTPException(401, "Invalid webhook signature")
    alert_text = body.alert if isinstance(body.alert, str) else str(body.alert)
    prompt = (
        "Auto-triage this SIEM webhook alert. Return severity, MITRE mapping, verdict, actions.\n\n"
        f"SOURCE: {body.source or 'unknown'}\nALERT:\n{alert_text}"
    )
    try:
        result = await _complete("soc", prompt)
    except Exception as exc:
        ERRORS.labels("/v1/webhook").inc()
        raise HTTPException(502, str(exc)) from exc
    notify = {"text": f"[Hancock] webhook triage\n{result[:3500]}"}
    # Notification delivery is best-effort: the triage already succeeded, so a Slack/Teams
    # outage must not turn this response into an error.
    await _notify(settings.hancock_slack_webhook, notify)
    await _notify(settings.hancock_teams_webhook, {"text": notify["text"]})
    return {"mode": "soc", "response": result}
