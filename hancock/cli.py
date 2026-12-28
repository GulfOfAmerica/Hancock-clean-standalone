from __future__ import annotations

import argparse
import asyncio
import sys

import uvicorn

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
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_modes:
        for mode in sorted(VALID_MODES):
            print(mode)
        return 0
    settings = get_settings()
    if args.server:
        host = args.host or settings.hancock_host
        port = args.port or settings.hancock_port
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

        print(asyncio.run(_run()))
        return 0
    build_parser().print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
