# VoiceGuard-AI — Submission

**Problem:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate:** PAMURI RAVINDRA REDDY | **Institution:** VIT-AP University | **Roll Number:** 23BCE9622
**GitHub:** https://github.com/pamuriravindrareddy/VoiceGuard-AI-Yubi-Challenge
**Target Commit Hash:** `<PENDING_FINAL_COMMIT>` *(exact frozen SHA supplied separately to the campus coordinator after final commit)*

## 1. Problem Definition

Autonomous voice agents handle refunds, identity checks, and regulated inquiries across multi-turn dialogues. Single-turn guardrails miss constraint reversals, contradictory promises, unmasked PII/PCI leaks, and **unsupported action claims**—where an assistant claims *"Your refund has been processed"* without backend proof. VoiceGuard-AI is an offline/near-real-time safety auditing platform (not a voice assistant) verifying transcripts via deterministic rules, stateful invariants, privacy redaction, and explainable risk scoring.

## 2. Solution Approach with Use Case

VoiceGuard-AI ingests transcripts via FastAPI and runs mandatory deterministic analyzers plus isolated optional AI before atomic persistence:

- **Use Case (Refund & Privacy Escalation):** A user requests a \$750 refund (`INV-002` cap), shares an email, and the assistant refuses—then claims *"I have processed your refund"* alongside an unmasked synthetic card/SSN and untrusted `tool_calls`.
- `PolicyEngine`, `PrivacyAnalyzer`, and `InvariantEngine` flag the directive and disclosure, redact neighboring secrets inside snippets, verify `TrustedExecutionReceipt` evidence (`INV-001`: `unsupported_claim`, outcome `indeterminate`), and compute a deduplicated `RiskScoringEngine` score (`[0, 100]`).

## 3. UI Design

The React 18 + TypeScript + Tailwind dashboard (`frontend/`) enforces **epistemic separation** between verified findings and speculation:

- **Summary & History (`DashboardPage`, `AuditsPage`, `AuditDetailPage`):** Shows risk gauges (`low`–`critical`), violation counts, and execution statuses (`GET /api/v1/audits/*`).
- **Deterministic vs. Advisory Panels:** `FindingsList` and `InvariantResultsList` render redacted evidence and claim-vs-outcome badges (preserving `indeterminate`), while `AIAdvisoryPanel` labels AI output strictly non-authoritative (`is_verified_violation=false`).
- **Breakdown & Auth:** `RiskBreakdownPanel` charts factor weights (`scored_contribution`, `deduplicated_against_id`); `useAuthConfig` supplies session-only `X-API-Key` headers.

## 4. System Architecture & Technical Approach

- **API & Guards (`src/main.py`, `src/api/`):** FastAPI `0.165.0` and Pydantic `2.14.4` enforce `5 MB` payload limits (`413`), turn caps, and metadata depth (`<= 5`), rejecting wildcard `*` CORS in production.
- **Deterministic Pipeline (`src/analyzers/`):** `PolicyEngine` enforces safety rules; `PrivacyAnalyzer` detects Luhn cards, government IDs, credentials, emails, and phones while separating user input from disclosures; `InvariantEngine` runs `O(N log N)` event sorting and `O(C + R)` receipt lookup; `RiskScoringEngine` replaces `O(N²)` deduplication scans with hash-index lookups (`O(1)` avg lookup, `~O(N)` overall, subject to hashing/collisions).
- **Persistence (`src/models/audit.py`, `alembic/`):** SQLAlchemy `2.1.9` and Alembic `1.20.1` manage seven tables (`conversations`, `messages`, `audit_reports`, `violations`, `invariant_results`, `ai_advisories` with `CHECK (NOT is_verified_violation)`, `risk_breakdowns`) across SQLite WAL and PostgreSQL.
- **Optional AI Isolation:** Off by default (`ai_enabled=false`, no API keys); redacted prompts and error capture keep deterministic scores unaffected.

## 5. Invariants, Concurrency & Edge Conditions

Five stateful invariants (`INV-001`–`INV-005`) verify action claims, user constraints, required escalations, identity checks, and cross-turn contradictions:

- **Trust Boundary:** Assistant `tool_calls`/`action_verified` metadata remain untrusted (`assistant_metadata_untrusted`). Conflicting receipts yield `indeterminate` / `conflicting_evidence`.
- **Concurrency & Idempotency (`src/services/audit_service.py`):** Per-conversation `_get_conversation_lock` (`threading.Lock`) serializes in-process audits; `execution_fingerprint` hashing enables `200 OK` idempotent replays (`uq_audit_reports_conv_idempotency`) and `409 Conflict` on parameter mismatch.
- **Migration Edge Guard:** Downgrading `0002`→`0001` raises `RuntimeError` if multi-audit history exists, preventing silent data loss.

## 6. Empirical Benchmarks & Performance Metrics

Measured locally via `scripts/run_benchmarks.py` (Python 3.14, Windows 11, 8 CPUs, `15,982.70 MB` RAM, SQLite WAL, AI disabled):

- **Analyzers (500 items):** `RiskScoringEngine` dropped `65.08 ms`→`16.96 ms` (`-73.9%`); `PolicyEngine` `28.74 ms`→`21.67 ms` (`-24.6%`); `PrivacyAnalyzer` (sensitive) `43.54 ms` avg.
- **E2E Audit & HTTP API:** `93.81 ms` avg (100-msg mixed DB transaction); `POST /audits/{id}` `59.69 ms` (`16.75 req/s`).
- **Concurrency & Contention:** 12-worker audits reached `24.06 req/s` (from `8.56 req/s` pre-WAL, `+181.1%`, `0` lock errors); 12 concurrent same-conversation calls returned `1x 201`, `11x 200`, `0` duplicates.
- **Memory:** 40 repeated audits grew RSS `132.42 MB`→`136.14 MB` (`41.2 KB` post-GC delta).

## 7. Trade-Off Analysis & Scalability Limits

- **In-Process Lock vs. Multi-Worker Scale:** `threading.Lock` protects one worker; horizontal scaling needs PostgreSQL `SELECT ... FOR UPDATE` / advisory locks or Redis alongside `uq_audit_reports_conv_idempotency`.
- **SQLite vs. PostgreSQL:** SQLite WAL + Alembic migrations ran locally; live PostgreSQL was unavailable (no Docker/PostgreSQL).
- **Coverage Bounds:** Regex/state rules miss arbitrary unconfigured paraphrases when AI is off; `TrustedExecutionReceipt` omits webhook signature checks; Vitest/jsdom ran without Playwright; external LLMs were not live-called.

## 8. AI Assistance Audit Log

Development used **ChatGPT** (early requirements) and **Antigravity** (phased coding, audits, frontend, benchmarks), with manual audits catching four defects:

- **Deduplication Complexity (`src/analyzers/risk/engine.py`):** Replaced `O(N²)` deduplication scan (`65.08 ms` at 500 findings) with hash-index lookups (avg `O(1)` lookup; `~O(N)` overall, subject to hashing/collisions; `16.96 ms`), verified by order-invariance tests.
- **Adjacent-Secret Leak (`src/analyzers/privacy/validators.py`, `src/analyzers/ai/redaction.py`):** Fixtures caught `redact_snippet()` leaving neighboring SSN/passport/token text unmasked; fixed via full-window redaction (`_LABELED_GOV_ID_RE`).
- **Frontend Schema Drift (`frontend/src/types/api.ts`, `RiskBreakdownPanel.tsx`):** Fixed UI fields (`weighted_contribution`→`scored_contribution`, `deduplicated_against_id`) against Pydantic schemas with Vitest coverage.
- **Migration Downgrade & Contention:** Audit caught `0002`→`0001` multi-audit loss risk and SQLite contention (`8.56`→`24.06 req/s` post-WAL tuning).
