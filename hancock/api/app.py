from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid

from fastapi import FastAPI, Request, Response

from hancock import __version__
from hancock.api.metrics import metrics_payload
from hancock.api.routes import router

access_logger = logging.getLogger("hancock.access")
if not access_logger.handlers:
    # Emit one JSON object per line on stderr regardless of the root logger config.
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    access_logger.addHandler(_handler)
    access_logger.setLevel(logging.INFO)
    access_logger.propagate = False


def access_log_enabled() -> bool:
    """Structured JSON access logs are on unless HANCOCK_ACCESS_LOG is falsey."""
    return os.environ.get("HANCOCK_ACCESS_LOG", "1").strip().lower() not in {"0", "false", "no", "off"}


def _emit_access_log(
    *,
    request_id: str,
    method: str,
    path: str,
    status: int,
    duration_ms: float,
) -> None:
    if not access_log_enabled():
        return
    record = {
        "event": "request",
        "request_id": request_id,
        "method": method,
        "path": path,
        "status": status,
        "duration_ms": round(duration_ms, 2),
    }
    access_logger.info(json.dumps(record, separators=(",", ":")))


_VALID_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _resolve_request_id(header_value: str | None) -> str:
    if header_value:
        candidate = header_value.strip()
        if _VALID_REQUEST_ID.fullmatch(candidate):
            return candidate
    return uuid.uuid4().hex


def create_app() -> FastAPI:
    app = FastAPI(
        title="Hancock",
        description="CyberViser Hancock — AI cybersecurity co-pilot",
        version=__version__,
    )

    @app.middleware("http")
    async def request_context_and_security_headers(request: Request, call_next):
        request_id = _resolve_request_id(request.headers.get("X-Request-ID"))
        request.state.request_id = request_id
        started = time.perf_counter()
        try:
            response: Response = await call_next(request)
        except Exception:
            _emit_access_log(
                request_id=request_id,
                method=request.method,
                path=request.url.path,
                status=500,
                duration_ms=(time.perf_counter() - started) * 1000,
            )
            raise
        _emit_access_log(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            duration_ms=(time.perf_counter() - started) * 1000,
        )
        response.headers["X-Request-ID"] = request_id
        for key, value in SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        rl = getattr(request.state, "rate_limit", None)
        if isinstance(rl, dict):
            response.headers.setdefault("X-RateLimit-Limit", str(rl["limit"]))
            response.headers.setdefault("X-RateLimit-Remaining", str(rl["remaining"]))
            response.headers.setdefault("X-RateLimit-Window", str(rl["window_s"]))
        return response

    app.include_router(router)

    @app.get("/metrics")
    async def metrics() -> Response:
        body, ctype = metrics_payload()
        return Response(content=body, media_type=ctype)

    return app


app = create_app()
