# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.3.0] - 2026-12-28

### Added

- `hancock --ask ... --json` prints the answer as a JSON object `{"mode": ..., "response": ...}` (the resolved mode is reported) instead of plain text. `--json` without `--ask` exits 2 with an error.
- Tests for CLI backend failures, `--json`, port and configuration validation, and webhook notification delivery failures (`tests/test_round4.py`).

### Fixed

- `hancock --ask` no longer prints a Python traceback when the LLM backend is unreachable or returns an error; it prints `error: <backend> backend request failed: ...` on stderr.
- `hancock --server` rejects ports outside 1–65535 (from `--port` or `HANCOCK_PORT`) with a clear error. Previously, for example, `--port 70000` was silently wrapped to port 4464 by the OS.
- Invalid configuration (for example `HANCOCK_LLM_BACKEND=bogus` or a non-integer `HANCOCK_PORT`) now produces a one-line `error: invalid configuration: ...` message from the CLI instead of a settings traceback.
- `POST /v1/webhook` no longer fails with HTTP 500 when a configured Slack or Teams notification URL is unreachable or rejects the message. The triage result is returned as usual, and the delivery failure is logged (without the destination URL).

### Changed

- CI runs the test suite on Python 3.11, 3.12, and 3.13 (previously 3.12 only) and caches pip downloads.

### Behavior changes

- `hancock --ask` exits 1 with a one-line error on stderr (instead of a traceback) when the backend request fails.
- `hancock --server` exits 2 when the port is outside 1–65535.
- The CLI exits 2 with a one-line error when settings fail validation (previously an unhandled traceback, exit 1).
- `POST /v1/webhook` returns 200 with the triage result even if Slack/Teams notification delivery fails (previously HTTP 500).

## [1.2.0] - 2026-12-28

### Added

- `hancock --version` prints `hancock 1.2.0`.
- `hancock --list-modes` lists the supported modes.
- Structured JSON access log (one line per request on stderr) with `request_id`, `method`, `path`, `status`, and `duration_ms`. Request bodies, query strings, and headers are never logged. Disable with `HANCOCK_ACCESS_LOG=0`.

### Changed

- Package version is now `1.2.0` in `hancock.__version__` and `pyproject.toml`, matching the v1.2.0 release (was `1.1.0`). `/health`, `/v1/readiness`, and the OpenAPI schema report the new value.
- `/v1/*` request bodies now reject empty or whitespace-only required text, text longer than 32,000 characters, chat `temperature` outside 0–2, and chat `messages` entries with an unknown role or blank content. These return HTTP 422 with a field-level message.
- `hancock --ask ""` (empty or whitespace-only) now exits 2 with an error instead of printing help.
- `hancock --ask ... --mode <unknown>` still falls back to `auto`, but now prints a warning listing valid modes.

## [1.1.0]

- `X-Request-ID`, security and rate-limit headers, and `/v1/readiness`.
