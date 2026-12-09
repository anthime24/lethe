<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Changelog

All notable changes to Léthé are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); the project predates semantic version tags.

## [Unreleased]

### Added
- **Authenticated sessions** — the scope may carry a `session` (`cookies`/`headers`); its values are
  stored as vault secrets (never shown to the model) and injected into HTTP tools (`sqlmap --cookie`,
  `nuclei`/`httpx`/`katana`/`ffuf -H "Cookie: …"`) only inside the container. Unblocks login-gated
  targets (DVWA, Mutillidae).
- **Tool verdict extraction** — `sqlmap`/`nuclei` conclusions (injectable, payload, DBMS, high/critical
  matches) are surfaced at the top of the tool output (and the event snippet), instead of a truncated
  banner.
- **Auto-report on proof** — a confirmed tool verdict makes the orchestrator emit a `report_finding`
  itself (deduplicated), so a demonstrated vulnerability becomes a recorded finding without depending
  on the model's discipline. Validated end-to-end against live DVWA (confirmed SQLi → CONFIRMED/high).
- **Multi-phase orchestration** — a campaign now runs a reconnaissance phase (`web` role) then a
  dedicated **exploitation** phase (`exploit` role, focused on `sqlmap`/`nuclei` against discovered
  endpoints). The fact graph persists across phases, so the exploit phase sees what recon found.
- **Per-phase closing gate** — a phase cannot be declared complete until a required tool class has
  run (content discovery in recon, an exploitation tool in exploit). Per-phase iteration budget.
- **Reporting-as-a-tool** — `report_finding` and `record_fact` are first-class tools offered to the
  model every turn, so models that drive the structured tool channel can actually report (text-JSON
  fallback kept).
- **Readable campaign journal** (`report.journal.md`) — a `JournalObserver` writes, live, what the
  model *does* and *thinks* (reasoning captured from a dedicated field or `<think>` blocks), phase by
  phase. New `--journal` CLI option.
- **Discipline guards** G1 (anti-duplicate tool calls), G2 (phase gating on tool class), G3
  (anti-note-spam), with corrective messages injected into the prompt.
- Model client resilience: retry on transient 5xx and surface the response body in errors.
- Tooling & docs: GitHub Actions CI (ruff + pyright + pytest), bilingual README (EN/FR),
  `examples/`, `CONTRIBUTING.md`, this changelog.

### Changed
- **Tolerant parsing** — findings/facts are extracted even when the JSON is wrapped in prose; a
  non-parsable model turn no longer silently ends a phase (it injects a correction and continues,
  bounded by `--max-iter`), closing the `unparsed_content` escape hatch.
- Relicensed from **Apache-2.0 to GNU AGPL-3.0-or-later** across all modules and tests.
- **Exploit targeting** — the exploitation methodology now prioritises URLs carrying a query
  parameter (`?id=…`), starting with the scope's own targets; an HTTP 500 without a parameter is
  demoted to a secondary hint (it previously misdirected the model onto parameterless pages).

### Fixed
- **Recomposed targets no longer blocked** — a target rebuilt by the model as
  `<url/host placeholder>` + a discovered `/path?query` (e.g. `URL_002/vulnerabilities/sqli/?id=1`)
  was rejected as an "Unknown placeholder" (`exit -1`), so `sqlmap`/`nuclei` never ran. The
  exfiltration check now rehydrates the leading placeholder and keeps a path/port/query/fragment
  suffix, while still validating the *real* host against the scope. This was the blocker behind the
  benchmark's zero findings; with it fixed, a full model-driven campaign reaches a **CONFIRMED/high**
  SQLi finding on authenticated DVWA end-to-end.

### Notes
- Reaching a confirmed, exploited finding depends on the model's agentic depth and the target's
  shape; the orchestration, privacy invariant and reporting channel are validated end-to-end against
  OWASP Juice Shop, DVWA and Mutillidae with `qwen3.5:35b-a3b`.
