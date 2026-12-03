<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Changelog

All notable changes to Léthé are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); the project predates semantic version tags.

## [Unreleased]

### Added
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

### Notes
- Reaching a confirmed, exploited finding depends on the model's agentic depth and the target's
  shape; the orchestration, privacy invariant and reporting channel are validated end-to-end against
  OWASP Juice Shop, DVWA and Mutillidae with `qwen3.5:35b-a3b`.
