# Agentic SRE Alert Triage & Postmortem Copilot

[![CI](https://github.com/nazaa-arch/agentic-sre-postmortem-copilot/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/agentic-sre-postmortem-copilot/actions/workflows/ci.yml) ![Version](https://img.shields.io/badge/version-1.0.0-0969da) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--24-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Production-grade **SRE Incident Triage & Blameless Postmortem Copilot** for automated Docker/VPS log monitoring, multi-service root-cause correlation, MTTD/MTTR calculation, omnichannel Telegram/WhatsApp incident alerting, and Human-in-the-Loop (HITL) postmortem generation. Runs **100% offline deterministically** with optional OpenAI-compatible LLM narrative enrichment.

## Architecture & Capabilities

### 1. Multi-Source Log & Docker Container Ingestion (`sre_copilot/ingestion.py`)
- **Auto-detecting line parser** for mixed production streams:
  - **Structured JSON / JSONL** (FastAPI, structlog, Caddy JSON logs with Unix epoch or ISO-8601 timestamps)
  - **Docker Compose stdout/stderr** (`container_name | 2026-...`, `exited with code 137`, `Container ... Restarting`)
  - **Nginx / Caddy** access logs (auto-mapping `5xx -> ERROR`, `4xx -> WARN`) and error logs
  - **Systemd / Syslog** (RFC 3164 & RFC 5424, kernel OOM killer, unit restart loops) and **Redis** logs
- **Automatic Timestamp Normalization** to canonical UTC ISO-8601 and **Log-Signature Deduplication** (`<uuid>`, `<ip>`, `<hex>`, `<n>`) clustering burst errors into fingerprints with burst rate (`/min`).

### 2. Automated Anomaly & Root-Cause Triage Engine (`sre_copilot/analyzer.py`)
- Detects and ranks 7 production failure classes with calibrated confidence scores and exact evidence log lines:
  - `OOM_KILL` (`exit code 137`, `Out of memory: Killed process`, `OOMKilled`)
  - `SQLITE_BUSY` (`database is locked`, `SQLITE_BUSY`)
  - `UPSTREAM_5XX_CASCADE` (`502`/`503`/`504`, `upstream timed out`, `Connection refused`)
  - `CONNECTION_POOL_EXHAUSTION` (`QueuePool limit`, `too many clients`, `max_connections`)
  - `DISK_FULL` (`ENOSPC`, `No space left on device`)
  - `TLS_CERT_EXPIRY` (`certificate has expired`, `x509`, `SSL_ERROR_EXPIRED_CERT_ALERT`)
  - `CRASH_LOOP_RESTART` (`Restarting`, `CrashLoopBackOff`, `Scheduled restart job`)
- **Cross-Service Temporal Burst Correlation**: Automatically links upstream root causes (e.g. `OOM_KILL` or `SQLITE_BUSY`) to downstream cascades (`UPSTREAM_5XX_CASCADE` / `CRASH_LOOP_RESTART`).
- **Detection & Recovery Metrics**: Computes **MTTD** (Mean Time To Detect) and **MTTR** (Mean Time To Recover) with dual-timezone **`Asia/Jakarta` (WIB) + UTC** timelines.

### 3. Blameless SRE Postmortem, Runbook & Omnichannel Alerts (`sre_copilot/postmortem.py`)
- Generates structured **Markdown + JSON Postmortems** containing Executive Summary, Impact & MTTD/MTTR Metrics, Correlated WIB/UTC Timeline, Root Causes & Evidence, tailored **5-Whys**, prioritized **Action Items (Priority/Owner/SLA)**, copy-pasteable Docker/VPS runbook commands, and HITL approval gates (`PENDING_REVIEW -> APPROVED / REJECTED`).
- Emits compact **Telegram Markdown**, **WhatsApp Text**, and **Webhook JSON** alert payloads ready for omnichannel dispatch.

### 4. FastAPI REST API, CLI & MCP Server
- **FastAPI API (`sre_copilot/api.py`)**: `GET /health`, `POST /api/v1/analyze`, `POST /api/v1/postmortem`, `POST /api/v1/postmortems/{id}/approve|reject`, and `POST /api/v1/watch-once`.
- **CLI (`sre-copilot`)**: `analyze`, `postmortem`, `watch-once`, `serve`, plus legacy `triage` and `mcp` (stdio JSON-RPC 2.0 server).

## Installation

```bash
git clone https://github.com/nazaa-arch/agentic-sre-postmortem-copilot.git
cd agentic-sre-postmortem-copilot
pip install -e ".[dev]"
```

Optional Next.js dashboard (`src/app/`):
```bash
npm install && npm run dev
```

## Quick Start (CLI & API)

```bash
# 1. Analyze synthetic Docker/Nginx/FastAPI OOMKill -> 502 cascade logs
sre-copilot analyze examples/incident_oom_502_cascade.log --incident-id INC-2026-001

# 2. Generate a blameless Markdown postmortem (WIB + UTC) + Telegram/WhatsApp alerts
sre-copilot postmortem examples/incident_oom_502_cascade.log \
  --incident-id INC-2026-001 --alert --output INC-2026-001.postmortem.md

# 3. One-shot watcher for cron / systemd timers (exits 2 on incident >= SEV-2)
sre-copilot watch-once examples/incident_sqlite_busy_pool.log \
  --min-severity SEV-2 --alert-format telegram --exit-on-alert

# 4. Start the FastAPI server
sre-copilot serve --host 0.0.0.0 --port 8000

# 5. Start the stdio MCP server (Claude / Cursor / Antigravity)
sre-copilot mcp
```

### Optional OpenAI-Compatible Narrative Enrichment
By default the copilot runs **100% offline**. To enrich executive summaries with an OpenAI-compatible model, set:
```bash
export SRE_LLM_API_KEY="sk-..."
export SRE_LLM_BASE_URL="https://api.openai.com/v1"
export SRE_LLM_MODEL="gpt-4o-mini"
sre-copilot postmortem examples/incident_oom_502_cascade.log --llm
```

## Testing & Linting

```bash
ruff check sre_copilot tests
pytest -v
```

## License

[MIT](LICENSE)
