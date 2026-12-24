# Changelog

All notable changes to **agentic-sre-postmortem-copilot** are documented in this file.

## [1.0.0] - 2026-12-24 (`update`)

### Added
- **Multi-Source Log & Docker Container Ingestion (`sre_copilot/ingestion.py`)**: Auto-detecting parser for structured JSON/JSONL, Caddy JSON, Docker Compose stdout/stderr & exit/restart events, Nginx access/error logs, Redis logs, and systemd/syslog (RFC 3164 & RFC 5424), with UTC timestamp normalization and burst log-signature deduplication.
- **Automated Anomaly & Root-Cause Triage Engine (`sre_copilot/analyzer.py`)**: Detects and correlates `OOM_KILL` (exit 137), `SQLITE_BUSY` (`database is locked`), `UPSTREAM_5XX_CASCADE` (`502`/`504`/timeouts), `CONNECTION_POOL_EXHAUSTION`, `DISK_FULL` (`ENOSPC`), `TLS_CERT_EXPIRY`, and `CRASH_LOOP_RESTART` with cross-service temporal causal ranking, confidence scores, exact evidence lines, and automatic/override **MTTD/MTTR** calculation.
- **Blameless SRE Postmortem & Omnichannel Alert Generator (`sre_copilot/postmortem.py`)**: Generates structured Markdown + JSON postmortems with dual-timezone **`Asia/Jakarta` (WIB) + UTC** timelines, tailored 5-Whys, Action Items (Priority/Owner/SLA), Docker/VPS diagnostic runbooks, and compact **Telegram / WhatsApp / Webhook** incident alert payloads.
- **Optional OpenAI-Compatible LLM Narrative Enrichment (`sre_copilot/llm.py`)**: 100% offline deterministic operation by default with graceful fallback when configured.
- **FastAPI REST API (`sre_copilot/api.py`) & Expanded CLI (`sre_copilot/cli.py`)**: Added `/health`, `/api/v1/analyze`, `/api/v1/postmortem`, `/api/v1/postmortems/{id}/approve|reject`, `/api/v1/watch-once`, and CLI subcommands `analyze`, `postmortem`, `watch-once`, and `serve` (while preserving legacy `triage` and `mcp`).
- **Synthetic Incident Examples (`examples/`)** and `pyproject.toml` packaging with `sre-copilot` console entrypoint.
- **Comprehensive Pytest Suite & Ruff CI**: Upgraded `.github/workflows/ci.yml` to run `ruff check` and `pytest -v` on Python 3.11 and 3.13.

## [0.1.1] - 2026-12-19 (`update`)

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `unittest` on Python 3.11 and 3.13.
- CI status, update (`2026-12-19`), and MIT license badges in `README.md`.
- Repository `update` label and topic metadata for automated maintenance tracking.

### Verified
- All unit tests pass cleanly with `python -m unittest discover -s tests -v`.

## [0.1.0] - Rabu, 2 Desember 2026 (19.07 WIB)

### Added
- Initial MVP implementation for **Agentic SRE Alert Triage & Postmortem Copilot**.
