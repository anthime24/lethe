<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Léthé

> **Sovereign, autonomous penetration-testing platform driven by a local AI.**

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE) · 🇫🇷 [Version française](README.fr.md)

In Greek mythology, the **Lethe** is the river of oblivion: souls who drink from it forget everything. That is exactly this project's promise — **the AI model never remembers, and never sees, your target's real data.** It reasons only over anonymous tokens; the real values never leave your machine.

---

## ⚠️ Authorized use only

Léthé is a **penetration-testing** tool. Use it **only** on systems **you own** or for which you hold **explicit written authorization**. Using it against third-party systems without authorization is illegal. The authors accept no liability for misuse. The tool prints this warning on every launch.

---

## Why

AI-assisted pentest platforms usually send the target's raw data (IPs, hosts, credentials, URLs) to a model — often third-party-hosted. That is unacceptable in sensitive contexts (healthcare, critical infrastructure, personal data).

Léthé inverts the model: a **Privacy Gateway** tokenizes every sensitive value **before** it reaches the model, and rehydrates it only at the exact moment a tool runs, inside an isolated container, locally. The model, the logs and the long-term memory contain **only placeholders** (`URL_001`, `HOST_INTERNAL_002`, `CRED_001`…).

## How it works

```
        Local AI model  ──(placeholders only)──►  Orchestrator
             ▲                                          │
             │ re-tokenized outputs                     │ tool call (placeholder)
             │                                          ▼
        Privacy Gateway  ◄──ephemeral rehydration──►  MCP Toolbox (Docker container)
          (encrypted in-RAM vault)                     nmap / nuclei / httpx / sqlmap …
                                                           │
                                                           ▼
                                                        the target
```

- **Privacy Gateway** — per-campaign ephemeral vault (Fernet encryption in RAM, never on disk), deterministic placeholders, exfiltration control via typed arguments, output re-tokenization.
- **MCP Toolbox** — each tool (nmap, nuclei, httpx, katana, sqlmap, ffuf…) runs in a hardened, offline, non-root Docker image with supply-chain verification (pinned sha256 hashes).
- **Orchestrator** — a model ↔ tools loop. The model picks the tool; the orchestrator runs it and returns a tokenized output. It runs a **two-phase campaign** (reconnaissance → exploitation) with **discipline guards** and a tool-based reporting channel (see below).
- **Two-tier memory** — a typed working memory (fact graph) within a campaign + distilled cross-campaign lessons, with an anti-leak filter.
- **Observability** — a live stream, a replayable `events.jsonl` log, and a human-readable **journal** (`journal.md`) that records what the model *does* and what it *thinks* — all in placeholder form.
- **Report** — the final report is rehydrated **locally only**.

### Discipline guards & reporting

Local models are capable but undisciplined. Léthé constrains the loop in code rather than by prompt alone:

- **G1** blocks duplicate tool calls; **G2** gates each phase on a required tool class (content discovery in recon, an exploitation tool in exploit); **G3** caps note-spam.
- **Reporting-as-a-tool** — findings and facts are first-class tools (`report_finding`, `record_fact`) offered to the model every turn, so agentic models that drive the structured tool channel can actually report (a text-JSON fallback is kept for models that don't).
- **Tolerant parsing** — malformed-but-recoverable JSON is still parsed, and unparsed content never silently ends a phase.

## Project status (honest)

- ✅ **Autonomous campaign validated end-to-end** against local deliberately-vulnerable targets (OWASP Juice Shop, DVWA, Mutillidae) with a local model (`qwen3.5:35b-a3b` on an RTX 4090). The model runs the real chain: recon (`whatweb → wafw00f → naabu → httpx → katana → feroxbuster`) → **exploitation** (`nuclei`, `sqlmap` against discovered endpoints). Each tool runs in the container; outputs come back **re-tokenized**.
- ✅ **Privacy invariant held and tested** — the model and logs see only placeholders; *fail-closed* redaction of model-authored fields.
- ✅ **Reporting channel works** — facts and findings flow through dedicated tools; the two-phase split makes the model pivot to real exploitation.
- ⚠️ **Confirmed findings depend on model and target** — reaching a confirmed, exploited finding depends on the model's agentic depth and the target's shape (classic parameterized apps like DVWA exploit readily; SPA targets are harder). This is a model-capability frontier, not an orchestration gap. See [`docs/`](docs/) and the benchmark notes.
- Test suite: **1023 tests** (`python3 -m pytest`).

## Installation

```bash
git clone https://github.com/<you>/lethe.git && cd lethe
pip install -e .                      # installs the `lethe` command

# Docker toolbox (offensive tools, offline):
docker build -t lethe-toolbox:dev toolbox/

# A model served OpenAI-compatible (Ollama, vLLM…) with ≥ 20K context.
# With Ollama, set the context via a Modelfile:
printf 'FROM <your-model>\nPARAMETER num_ctx 20000\n' > Modelfile
ollama create <your-model>-ctx20k -f Modelfile
```

> **Important (num_ctx)** — the preflight measures the need (~20K tokens) and **refuses to start** rather than silently truncate. Ollama's OpenAI-compatible endpoint **ignores** `options.num_ctx` for some builds — set the context on the engine side (Modelfile above, or a launch flag for vLLM). Preload the model before a run to avoid a cold-load timeout.

## Usage

```bash
# scope.json : the authorized perimeter (see examples/scope.example.json)
echo '{"targets": ["http://localhost:3000"], "credentials": {}, "description": "authorized target"}' > scope.json

lethe run \
  --scope scope.json \
  --model-url http://localhost:11434/v1 \
  --model-name <your-model>-ctx20k \
  --num-ctx 20000 \
  --max-iter 25 \
  --report report.md
```

During the campaign you see the **live stream** (each tool, each finding), then an **end summary**. Alongside the report you get:

- **`report.md`** — the findings-centric final report (rehydrated, local).
- **`report.journal.md`** — a readable, step-by-step journal of what the model did **and thought**, phase by phase (great for understanding and debugging a run).
- **`report.events.jsonl`** — a replayable structured event log (placeholders only).

Options: `--quiet`, `-v` (verbose), `--journal <path>`, `--events <path>`, `--no-memory`, `--vault-ttl`, `--max-iter`. Run `lethe run --help` for all of them.

## Tests

```bash
python3 -m pytest -q                       # full suite
python3 -m pytest tests/observability/ -v  # observability
python3 -m pytest tests/test_campaign_observer.py -v   # log anti-leak
```

## Documentation

Design docs and implementation plans live in [`docs/`](docs/). The threat model and the orchestration/reporting design are the best entry points.

## Privacy: the threat model

- The AI model **never** receives a real value (IP, host, domain, URL, email, credential) — only deterministic placeholders.
- Tool outputs are **re-tokenized** before returning to the model.
- Long-term memory and logs contain **no** real value (anti-leak filter + fail-closed redaction at the log boundary).
- Only the **final report**, generated locally, is rehydrated with real values.
- The vault is **ephemeral** (RAM, TTL) and purged on completion or interruption.

## License & ownership

Léthé is released under the **GNU AGPL-3.0-or-later** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

**Copyright (C) 2026 Antonin Amouyal.** The AGPL conveys **no transfer of ownership**: the author retains copyright. The AGPL ensures that any modified version — or any **network service** built on Léthé — must itself stay open source under the AGPL and provide its source, preventing closed appropriation of the project.

Contributions are welcome via pull request; the official repository and project direction remain under the maintainer's control. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Tech stack

Python 3.12+ · `cryptography` (vault) · MCP SDK · Docker SDK · `httpx` · pytest/ruff/pyright. No network dependency when the test suite runs.
