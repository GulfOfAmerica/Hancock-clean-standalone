from __future__ import annotations

import argparse
import asyncio
import json
import sys

import uvicorn
from pydantic import ValidationError

from hancock import __version__
from hancock.backends import get_backend
from hancock.config import get_settings
from hancock.modes import VALID_MODES, normalize_mode, system_prompt


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hancock", description="CyberViser Hancock")
    p.add_argument("--server", action="store_true", help="Start FastAPI server")
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--ask", type=str, default=None, help="One-shot question")
    p.add_argument("--mode", default="auto")
    p.add_argument("--version", action="version", version=f"hancock {__version__}")
    p.add_argument("--list-modes", action="store_true", help="List supported modes and exit")
    p.add_argument(
        "--json",
        action="store_true",
        help="With --ask, print a JSON object {mode, response} instead of plain text",
    )
    return p


def _valid_port(port: int) -> bool:
    return 1 <= port <= 65535


def _format_settings_error(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ())) or "settings"
        parts.append(f"{loc.upper()}: {err.get('msg', 'invalid value')}")
    return "; ".join(parts) or str(exc)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_modes:
        for mode in sorted(VALID_MODES):
            print(mode)
        return 0
    if args.json and args.ask is None:
        print("error: --json requires --ask", file=sys.stderr)
        return 2
    try:
        settings = get_settings()
    except ValidationError as exc:
        print(f"error: invalid configuration: {_format_settings_error(exc)}", file=sys.stderr)
        return 2
    if args.server:
        host = args.host or settings.hancock_host
        port = args.port if args.port is not None else settings.hancock_port
        if not _valid_port(port):
            source = "--port" if args.port is not None else "HANCOCK_PORT"
            print(f"error: {source} must be between 1 and 65535 (got {port})", file=sys.stderr)
            return 2
        print(f"[CyberViser] Hancock API starting on {host}:{port}")
        uvicorn.run("hancock.api.app:app", host=host, port=port, reload=False)
        return 0
    if args.ask is not None:
        if not args.ask.strip():
            print("error: --ask must not be empty or whitespace-only", file=sys.stderr)
            return 2
        requested = (args.mode or "").strip().lower()
        if requested and requested not in VALID_MODES:
            print(
                f"warning: unknown mode {args.mode!r}; falling back to 'auto'. "
                f"Valid modes: {', '.join(sorted(VALID_MODES))}",
                file=sys.stderr,
            )
        mode = normalize_mode(args.mode)
        backend = get_backend(settings)

        async def _run() -> str:
            return await backend.chat(
                [
                    {"role": "system", "content": system_prompt(mode)},
                    {"role": "user", "content": args.ask},
                ]
            )

        try:
            answer = asyncio.run(_run())
        except Exception as exc:  # noqa: BLE001 - backend unreachable, HTTP error, bad response, ...
            detail = str(exc).strip() or exc.__class__.__name__
            print(
                f"error: {settings.hancock_llm_backend} backend request failed: {detail}",
                file=sys.stderr,
            )
            return 1
        if args.json:
            print(json.dumps({"mode": mode, "response": answer}))
        else:
            print(answer)
        return 0
    build_parser().print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
