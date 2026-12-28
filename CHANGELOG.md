# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
