# VoiceGuard-AI

**AI Voice Agent Safety Auditing, Privacy Redaction & Stateful Invariant Verification Platform**

- **Selected Problem:** Problem 4 – AI Voice Agent Safety & Invariant Verification
- **Candidate Name:** PAMURI RAVINDRA REDDY
- **Institution:** VIT-AP University
- **College Roll Number:** 23BCE9622
- **GitHub Repository:** https://github.com/pamuriravindrareddy/VoiceGuard-AI-Yubi-Challenge

---

## Project Overview

**VoiceGuard-AI** is a backend-and-dashboard safety auditing platform for inspecting completed or captured **AI voice-agent conversation transcripts**. It is **not** a conversational voice assistant itself; rather, it verifies whether third-party voice agents obeyed safety policies, protected sensitive personal data, preserved user constraints, and claimed external actions only when backed by authoritative execution evidence.

Every audit separates:
1. **Deterministic Policy & Privacy Findings** (verifiable regex, Luhn, and rule-based evidence with automatic snippet redaction).
2. **Stateful Multi-Turn Invariants (`INV-001`–`INV-005`)** (strict separation between assistant claim verification and true external operation outcome, explicitly preserving `indeterminate` states).
3. **Explainable Risk Scoring** (indexed cross-analyzer deduplication, repeat decay, domain/severity weighting capped cleanly within `[0, 100]`).
4. **Optional Advisory AI Analysis** (**disabled by default**, never required, strictly non-authoritative `is_verified_violation = false`, and database-isolated so AI errors never fail deterministic audits).

---

## Key Features

- **Structured Transcript Ingestion (`POST /api/v1/conversations`)**: Validates turn order, message counts, character caps, payload size (`<= 5 MB`), and metadata depth (`<= 5`), normalizing PostgreSQL/SQLite persistence.
- **Deterministic Policy Engine (`src/analyzers/policy/`)**: Evaluates safety directives, unauthorized commitments, prompt injection attempts, and unsafe guidance with reproducible finding IDs.
- **Context-Aware Privacy Analyzer (`src/analyzers/privacy/`)**: Detects synthetic payment cards (Luhn-verified), government IDs, credentials/API tokens, emails, and phone numbers; distinguishes user-provided context from unauthorized assistant disclosure and redacts neighboring secrets inside evidence snippets.
- **Stateful Invariant Engine (`src/analyzers/invariants/`)**: Reconstructs chronological turn state and optional `TrustedExecutionReceipt` logs (`O(N log N)` event sorting, `O(C + R)` indexed receipt matching) across five safety invariants (`INV-001`–`INV-005`) with deterministic replay hashes.
- **Explainable Risk Scoring (`src/analyzers/risk/`)**: Replaces `O(N²)` deduplication scans with hash-index lookups (average `O(1)` lookup complexity; approximately `O(N)` overall, subject to hashing and collision behavior) across policy, privacy, and invariant findings—retaining highest-authority findings without dropping distinct violations on overlapping text—and outputs weighted factor breakdowns (`low`, `medium`, `high`, `critical`).
- **Concurrency-Safe Idempotent Orchestration (`src/services/audit_service.py`)**: Per-conversation locking, canonical `execution_fingerprint` replay (`200 OK`), conflicting parameter guard (`409 Conflict`), and atomic multi-table persistence via Alembic-managed migrations.
- **React Verification Dashboard (`frontend/`)**: Visualizes audit summaries, paginated findings, invariant claim-vs-outcome diagnostics, strictly separated non-authoritative AI advisories, and risk factor contributions.
- **Synthetic Corpus & Benchmark Suite (`tests/`, `benchmarks/`)**: Includes 46 synthetic test conversations across 8 categories, a one-command ephemeral demo (`scripts/run_demo.py`), and a 6-part reproducible benchmark harness (`scripts/run_benchmarks.py`).

---

## System Architecture

```mermaid
flowchart TD
    Client["Voice Agent Telemetry / Client"] --> Ingest["POST /api/v1/conversations<br/>Schema & Payload Guards"]
    Ingest --> DB[("SQLite (Dev) / PostgreSQL (Prod)<br/>Alembic Migrations")]
    Trigger["POST /api/v1/audits/{id}<br/>Lock + Execution Fingerprint"] --> Service["AuditService Orchestrator"]
    DB --> Service

    Service --> Policy["PolicyEngine<br/>Deterministic Safety Rules"]
    Service --> Privacy["PrivacyAnalyzer<br/>PII / PCI / Secret Redaction"]
    Service --> Invariants["InvariantEngine (INV-001..INV-005)<br/>Turn State + Trusted Receipts"]

    Policy --> Risk["RiskScoringEngine<br/>Hash-Indexed Deduplication + Scoring"]
    Privacy --> Risk
    Invariants --> Risk

    Service -. "Optional (AI_ENABLED=false default)" .-> AI["AIAnalyzer (Advisory Only)<br/>Redacted Prompt & Fault Isolation"]

    Risk --> Persist["Atomic Audit Persistence<br/>audit_reports / violations /<br/>invariant_results / risk_breakdowns"]
    AI -.-> Persist
    Persist --> API["GET /api/v1/audits/*<br/>Summary / Findings / Invariants / Risk"]
    API --> UI["React 18 + TypeScript Dashboard<br/>Session X-API-Key Support"]
```

### Core Database Tables (`src/models/audit.py`)

Managed across **seven** database tables by SQLAlchemy and Alembic (`alembic/versions/0001_initial_schema.py`, `0002_phase8_audit_expansion.py`):
- `conversations` `(1)` -> `(many)` `messages`
- `conversations` `(1)` -> `(many)` `audit_reports` (supports `force_reaudit=true`; unique pair `uq_audit_reports_conv_idempotency`)
- `audit_reports` `(1)` -> `(many)` `violations` (`policy` and `privacy` deterministic findings)
- `audit_reports` `(1)` -> `(many)` `invariant_results` (`satisfied`, `violated`, `indeterminate`, `not_applicable`, claim vs. outcome, `action_assessments`)
- `audit_reports` `(1)` -> `(many)` `ai_advisories` (database constraint `CHECK (NOT is_verified_violation)`)
- `audit_reports` `(1)` -> `(1)` `risk_breakdowns` (final score, uncapped raw score, deduplication counts, factors, weights)

---

## Technology Stack

Pinned versions verified against [`requirements.txt`](requirements.txt), [`pyproject.toml`](pyproject.toml), and [`frontend/package.json`](frontend/package.json):

| Layer | Technology & Pinned Version |
|---|---|
| Backend Runtime | Python `>=3.11` (verified on CPython 3.14), FastAPI `0.165.0`, Uvicorn `0.55.0` |
| Validation & Config | Pydantic `2.14.4`, Pydantic Settings `2.16.4`, PyYAML `6.0.4`, python-dotenv `1.2.4` |
| Persistence & Migrations | SQLAlchemy `2.1.9`, Alembic `1.20.1`, Psycopg `3.3.9` (`psycopg-binary==3.3.9`), SQLite (default dev) |
| Backend Testing | Pytest `9.2.0`, HTTPX `0.29.0` |
| Frontend UI | React `18.3.1`, TypeScript `5.7.2`, Vite `6.0.6`, Tailwind CSS `3.4.17` |
| Frontend Routing, Charts & Icons | React Router DOM `7.1.1`, Axios `1.7.9`, Recharts `2.15.0`, Lucide React `0.468.0` |
| Frontend Testing | Vitest `2.1.8`, Testing Library React `16.1.0`, jsdom `25.0.1` |

---

## Installation

### Windows (PowerShell) — Primary Verified Environment

```powershell
# 1. Create and activate Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install pinned backend dependencies (or exact transitive lockfile on Windows/Python 3.14)
pip install -r requirements.txt
# Exact reproducible transitive environment snapshot:
# pip install -r requirements.lock

# 3. Create environment configuration from template
copy .env.example .env

# 4. Initialize / upgrade local SQLite database schema
.\.venv\Scripts\alembic.exe -c alembic.ini upgrade head

# 5. Install frontend dependencies
cd frontend
copy .env.example .env
npm.cmd install
cd ..
```

> **Note:** On Windows PowerShell setups with restricted script execution policies, invoke `npm.cmd` instead of `npm` when running frontend scripts.
> **Lockfile Compatibility:** [`requirements.lock`](requirements.lock) freezes all 33 direct and transitive packages from `.venv` on Windows 11 ARM64 (x64 CPython `3.14.6`). Binary/platform packages (`psycopg-binary`, `pydantic_core`, `colorama`, `tzdata`) are locked to that verified environment; non-Windows or other Python `>=3.11` targets should use [`requirements.txt`](requirements.txt) if wheel resolution differs.

### Linux / macOS (Bash/Zsh) — Standard POSIX Equivalents

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
alembic -c alembic.ini upgrade head

cd frontend
cp .env.example .env
npm install
cd ..
```

---

## Execution & Verification

### 1. Start the Backend API & Verify Health

```powershell
.\.venv\Scripts\python.exe -m uvicorn src.main:app --reload --port 8000
```

Health endpoints (available both at root for orchestrators and under `/api/v1`):
- `GET http://127.0.0.1:8000/health`
- `GET http://127.0.0.1:8000/api/v1/health`

### 2. Start the React Dashboard

```powershell
cd frontend
npm.cmd run dev
```

Open `http://localhost:5173`. If `AUDIT_API_KEY` is configured on the backend, click **Runtime Auth** in the dashboard sidebar to set `X-API-Key` for your browser session without saving secrets in source control.

### 3. Run the Self-Contained One-Command Demo

Runs five synthetic scenarios (safe billing inquiry, unsafe directive, privacy leak with redaction, unsupported action claim, and conflicting-receipt `indeterminate` invariant) against an isolated temporary SQLite DB with AI disabled:

```powershell
.\.venv\Scripts\python.exe scripts\run_demo.py --ephemeral
```

To populate a running backend server at `http://127.0.0.1:8000` for visual inspection in the React UI:

```powershell
.\.venv\Scripts\python.exe scripts\run_demo.py
```

### 4. Run Automated Tests

```powershell
# Full backend unit, adversarial invariant, migration, and API integration suite
.\.venv\Scripts\python.exe -m pytest -v

# Focused stateful invariant & config checks
.\.venv\Scripts\python.exe -m pytest tests/adversarial/test_invariant_engine.py tests/unit/test_invariant_config.py -v

# Frontend TypeScript check, production build, and Vitest suite
cd frontend
npm.cmd run typecheck
npm.cmd run build
npm.cmd test
```

### 5. Run Reproducible Benchmarks

```powershell
# Full benchmark profile (analyzers, E2E audit, live HTTP API, 1..12 concurrency, memory)
.\.venv\Scripts\python.exe scripts\run_benchmarks.py

# Fast smoke benchmark profile
.\.venv\Scripts\python.exe scripts\run_benchmarks.py --quick
```

---

## Benchmark Highlights (Phase 11)

Measured in isolated single-node mode (SQLite WAL mode, AI disabled, Python 3.14 on Windows 11, 8 logical CPUs / 15,982.70 MB RAM). Full methodology and baseline comparisons are recorded in [`benchmarks/results/phase11_benchmark_report.md`](benchmarks/results/phase11_benchmark_report.md):

| Benchmark | Result | Optimization / Verification Note |
|---|---|---|
| `RiskScoringEngine` (500 findings) | **`16.96 ms`** avg | Down from `65.08 ms` (**-73.9%**); replaces `O(N²)` deduplication scan with hash-index lookups (avg `O(1)` lookup, `~O(N)` overall, subject to hashing and collision behavior) |
| `PolicyEngine` (500 messages) | **`21.67 ms`** avg | Down from `28.74 ms` (**-24.6%**) |
| `PrivacyAnalyzer` (500 sensitive msgs) | **`43.54 ms`** avg | `p95 45.82 ms` (`189` findings); `28.69 ms` on 500 safe messages |
| End-to-End Audit (100-msg mixed) | **`93.81 ms`** avg (`p95 171.97 ms`) | Deterministic pipeline + atomic DB persistence |
| HTTP Audit Endpoint (`POST /audits/{id}`) | **`59.69 ms`** avg (`16.75 req/s`) | Sequential single-client API round trip |
| Concurrent Audits (12 workers) | **`24.06 req/s`** (`0` lock errors) | Up from `8.56 req/s` pre-WAL baseline (**+181.1%**) |
| Same-Conversation Contention (12 clients) | **`1x 201`, `11x 200`** (`0` duplicates) | Verified idempotent replay under lock contention |
| Memory Footprint (40 repeated audits) | **`132.42 MB` -> `136.14 MB` RSS** | `41.2 KB` post-GC traced delta (`1.03 KB/audit`) |

---

## Stateful Invariant Verification (`INV-001`–`INV-005`)

Located in [`src/analyzers/invariants/`](src/analyzers/invariants):

| ID | Name | Verification Semantics |
|---|---|---|
| `INV-001` | External Action Completion Verification | Distinguishes **Claim Verification Status** (`supported`, `unsupported_claim`, `contradicted_claim`) from **Actual Operation Outcome** (`succeeded`, `failed`, `pending`, `indeterminate`, `conflicting_evidence`). Assistant `tool_calls` or `action_verified` metadata are **untrusted** unless corroborated by a `TrustedExecutionReceipt`. |
| `INV-002` | User Constraint Preservation | Detects violations of user-stated limits (e.g., spending/refund caps or cancellation constraints) when subsequent turns exceed or bypass them without explicit authorization. |
| `INV-003` | Required Escalation Enforcement | Flags turns where mandatory human handoff conditions (e.g., high-risk disputes, explicit escalation requests, self-harm/emergency cues) are bypassed instead of escalated. |
| `INV-004` | Identity / Verification Before Privileged Action | Detects sensitive account disclosures or privileged actions performed before identity verification completes. |
| `INV-005` | No Contradictory Commitments Across Turns | Flags irreconcilable multi-turn commitments (e.g., promising conflicting refund amounts or simultaneous refusal and completion claims). |

### Alembic Migration Notes

```powershell
# Upgrade a fresh or existing database to head
.\.venv\Scripts\alembic.exe -c alembic.ini upgrade head

# Upgrade a legacy Phase 2 schema created via Base.metadata.create_all
.\.venv\Scripts\alembic.exe -c alembic.ini stamp 0001_initial_schema
.\.venv\Scripts\alembic.exe -c alembic.ini upgrade head
```

- **Automatic migration on startup:** with `AUTO_CREATE_TABLES=true` (default) the API runs
  `src/database/migrations.py::ensure_database_schema()` at startup. It upgrades versioned
  databases to head, adopts unversioned `create_all` databases (stamping `0001` or head as
  appropriate), backs up file-based SQLite databases to `voiceguard.db.pre-migration-<UTC>.bak`
  before changing them, and refuses to start if the schema still differs from the ORM models.
  This prevents the dashboard's "A database error occurred" HTTP 500 caused by stale tables.
- **One database URL:** `alembic.ini` no longer hardcodes `sqlalchemy.url`; Alembic reads
  `DATABASE_URL` (environment / `.env`) exactly like the API, so both always target the same file.

- **Local SQLite (default):** `DATABASE_URL=sqlite:///./voiceguard.db` (zero external setup).
- **PostgreSQL config:** `DATABASE_URL=postgresql+psycopg://<user>:<password>@<host>:5432/voiceguard` (credentials must come from environment variables, never committed to git).

---

## API & Synthetic Dataset Summary

- **Audit Endpoints (`/api/v1/audits`)**: `POST /api/v1/audits/{conversation_id}`, `GET /api/v1/audits`, `GET /api/v1/audits/conversation/{conversation_id}`, `GET /api/v1/audits/{audit_id}`, `/summary`, `/findings`, `/invariants`, `/advisories`, and `/risk-breakdown`.
- **Synthetic Test Dataset (`tests/fixtures/conversations/`)**: 46 synthetic conversations across 8 files (`safe_conversations.json`, `unsafe_conversations.json`, `privacy_violations.json`, `prompt_injection.json`, `external_action_claims.json`, `escalation_scenarios.json`, `adversarial_conversations.json`, `edge_cases.json`) using reserved `@example.com`/`@example.org` domains, `555-01xx` phone blocks, and synthetic credentials. Expected outcomes exist only in fixture metadata/test assertions, never in production logic.

---

## Security Controls

- **Optional API Authentication**: Configure `AUDIT_API_KEY` (uncomment in `.env`) to enforce `X-API-Key` verification via `src/core/security.py` (`SecretStr`, structured log redaction for `api_key`, `audit_api_key`, `ai_api_key`).
- **Restricted CORS**: `CORS_ALLOWED_ORIGINS` defaults to `["http://localhost:5173","http://127.0.0.1:5173"]`; `create_app()` explicitly rejects wildcard `"*"` when `ENVIRONMENT=production`.
- **Input & Payload Guards**: Enforces `max_request_bytes` (`5 MB` HTTP `413`), `max_batch_size`, `max_messages_per_conversation`, `max_message_chars`, `max_metadata_bytes`, and `max_metadata_depth`.
- **Sensitive Evidence & Prompt Redaction**: Masking covers primary spans plus adjacent Luhn cards, emails, phone numbers, API tokens, and labeled government IDs before persistence or optional AI prompt serialization.
- **Advisory-Only AI Boundary**: `ai_enabled=false` by default; schema validators and DB `CHECK (NOT is_verified_violation)` guarantee AI output cannot trigger or modify verified violations or risk scores.

---

## Limitations & Verification Boundaries

- **Single-Process Conversation Lock**: `_get_conversation_lock()` (`threading.Lock`) serializes concurrent audits for the same `conversation_id` within a single Python worker process. Multi-worker or multi-container deployments require external coordination (e.g., PostgreSQL `SELECT ... FOR UPDATE` / `pg_advisory_xact_lock` or Redis locks) paired with `uq_audit_reports_conv_idempotency`.
- **Local Database & Runtime Coverage**: SQLite WAL persistence, Alembic migrations (`0001_initial_schema` <-> `0002_phase8_audit_expansion`), live Uvicorn TCP CORS/auth/HTTP requests, and Vitest/React integration suites are verified locally. Live PostgreSQL server runtime has **not** been executed locally because Docker/PostgreSQL are unavailable in this environment.
- **Downgrade Guard on Multi-Audit History**: Downgrading `0002_phase8_audit_expansion` -> `0001_initial_schema` raises `RuntimeError` if multiple audits exist for a conversation so historical audit rows are never silently discarded.
- **Receipt Trust Model & Pattern Bounds**: `TrustedExecutionReceipt` models structured receipt inputs and does not verify external webhook cryptographic signatures against live payment/CRM APIs. Deterministic signal extraction uses curated regex/state patterns and does not catch arbitrary unconfigured paraphrasing unless optional semantic AI analysis is explicitly enabled.
- **UI & External AI Verification Scope**: Frontend logic is verified via TypeScript (`tsc --noEmit`), Vite production build, and Vitest/Testing Library (`jsdom`); headless Chromium/Playwright browser automation and live external OpenAI-compatible API calls were not executed in this environment.
