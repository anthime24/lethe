# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sinks d'observabilité : consomment les `Event` émis par l'orchestrateur.

- `NullObserver`      : no-op (défaut, coût nul).
- `JsonlObserver`     : journal durable, une ligne JSON par événement, flush à chaque ligne.
- `ConsoleObserver`   : flux live lisible (une ligne compacte par événement) + récap final.
- `FanoutObserver`    : relaie à plusieurs sinks.
- `RecordingObserver` : aide de test, garde les événements en mémoire.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Protocol, TextIO

from lethe.observability.events import Event


class Observer(Protocol):
    def emit(self, event: Event) -> None: ...

    def close(self) -> None: ...


class NullObserver:
    def emit(self, event: Event) -> None:
        pass

    def close(self) -> None:
        pass


class RecordingObserver:
    """Aide de test : accumule les événements reçus, dans l'ordre."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def emit(self, event: Event) -> None:
        self.events.append(event)

    def close(self) -> None:
        pass


class JsonlObserver:
    def __init__(self, path: str | Path) -> None:
        self._fh = open(path, "w", encoding="utf-8")

    def emit(self, event: Event) -> None:
        self._fh.write(json.dumps(event.as_dict(), ensure_ascii=False) + "\n")
        # Durable par ligne : le fichier reste exploitable même si la campagne plante.
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()  # idempotent côté fichier


class FanoutObserver:
    """Relaie chaque événement à plusieurs sinks, sans qu'aucun ne puisse faire échouer les autres.

    Un sink cassé (disque plein, flux fermé...) dégrade l'observabilité, jamais la campagne : son
    exception est absorbée (seul `Exception`, pas `KeyboardInterrupt`) et signalée UNE fois sur
    stderr ; les autres sinks reçoivent l'événement et sont tous fermés.
    """

    def __init__(self, observers: list[Observer]) -> None:
        self._observers = list(observers)
        self._warned: set[int] = set()  # indices des sinks déjà signalés (pas de spam par événement)

    def _degraded(self, index: int, obs: Observer, action: str, exc: Exception) -> None:
        if index in self._warned:
            return
        self._warned.add(index)
        try:
            print(
                f"[observabilité] sink {type(obs).__name__} en échec ({action}) : {exc!r} "
                "— ignoré, la campagne continue",
                file=sys.stderr,
            )
        except Exception:  # stderr lui-même cassé : on se tait plutôt que de tuer la campagne
            pass

    def emit(self, event: Event) -> None:
        for i, obs in enumerate(self._observers):
            try:
                obs.emit(event)
            except Exception as exc:
                self._degraded(i, obs, "emit", exc)

    def close(self) -> None:
        for i, obs in enumerate(self._observers):
            try:
                obs.close()
            except Exception as exc:
                self._degraded(i, obs, "close", exc)


def _one_line(value: Any, limit: int = 200) -> str:
    """Rend `value` sur une seule ligne (espaces/sauts de ligne écrasés), tronquée à `limit`."""
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _fmt_args(args: Any) -> str:
    if isinstance(args, dict):
        if list(args) == ["target"]:
            return _one_line(args["target"], 100)
        return _one_line(", ".join(f"{k}={v}" for k, v in args.items()), 100)
    if args is None:
        return ""
    return _one_line(args, 100)


def _fmt_duration(duration: Any) -> str:
    if isinstance(duration, (int, float)):
        return f"{duration:.0f}s"
    return f"{duration}s"


class ConsoleObserver:
    """Flux live compact : une ligne par événement, puis un récap sur `campaign_end`.

    Le récap est dérivé des compteurs tenus au fil de l'eau (aucune liste d'événements
    n'est conservée). `events_path` / `report_path` sont facultatifs et ne servent qu'à
    afficher où trouver le journal et le rapport dans le récap.
    """

    def __init__(
        self,
        stream: TextIO | None = None,
        verbose: bool = False,
        *,
        events_path: str | Path | None = None,
        report_path: str | Path | None = None,
    ) -> None:
        # Résolu à la construction (et non en valeur par défaut) pour suivre un sys.stdout redirigé.
        self._stream: TextIO = stream if stream is not None else sys.stdout
        self._verbose = verbose
        self._events_path = events_path
        self._report_path = report_path
        # Compteurs
        self._tool_calls = 0
        self._tools: Counter[str] = Counter()
        self._finding_status: Counter[str] = Counter()
        self._finding_severity: Counter[str] = Counter()
        self._findings = 0
        self._facts = 0
        self._phases: list[tuple[str, str]] = []  # (phase, reason), dans l'ordre

    # -- sortie -----------------------------------------------------------

    def _write(self, text: str) -> None:
        try:
            self._stream.write(text + "\n")
        except UnicodeEncodeError:
            # Un terminal non-UTF-8 ne doit jamais faire planter la campagne.
            enc = getattr(self._stream, "encoding", None) or "ascii"
            self._stream.write(text.encode(enc, "replace").decode(enc, "replace") + "\n")
        self._stream.flush()

    # -- API Observer -----------------------------------------------------

    def emit(self, event: Event) -> None:
        if event.kind == "campaign_end":
            self._write(self._summary(event))
            return
        self._write(self._line(event))

    def close(self) -> None:
        pass  # on ne ferme pas un flux que l'on ne possède pas (stdout)

    # -- formatage d'une ligne ---------------------------------------------

    def _line(self, event: Event) -> str:
        d = event.data
        prefix = f"[{event.phase} · {event.iteration}]"
        kind = event.kind

        if kind == "phase_start":
            return f"{prefix} ▶ phase {event.phase}"

        if kind == "tool_call":
            tool = d.get("tool", "?")
            self._tool_calls += 1
            self._tools[str(tool)] += 1
            return f"{prefix} → {tool}({_fmt_args(d.get('args'))})"

        if kind == "tool_result":
            code = d.get("exit_code")
            timed_out = bool(d.get("timed_out"))
            parts: list[str] = []
            if code is not None:
                parts.append(f"exit={code}")
            if timed_out:
                parts.append("timeout")
            if d.get("withheld"):
                parts.append("withheld")
            mark = "" if code is None and not timed_out else ("✓" if code == 0 and not timed_out else "✗")
            line = f"{prefix} ← {d.get('tool', '?')}"
            if mark:
                line += f" {mark}"
            if parts:
                line += " " + " ".join(parts)
            snippet = d.get("output_snippet")
            if self._verbose and snippet:
                line += f" | {_one_line(snippet)}"
            return line

        if kind == "finding":
            status = str(d.get("status") or "unknown")
            severity = str(d.get("severity") or "unknown")
            self._findings += 1
            self._finding_status[status] += 1
            self._finding_severity[severity] += 1
            return f"{prefix} ✦ finding: {_one_line(d.get('title', '?'), 120)} ({status}, {severity})"

        if kind == "fact":
            self._facts += 1
            # `kind` est une clé réservée de l'Event : le type du fact vit sous une autre clé.
            label = d.get("fact_kind") or d.get("type") or ""
            ident = d.get("id", "")
            return f"{prefix} · fact: {_one_line(f'{label} {ident}'.strip() or '?', 120)}"

        if kind == "phase_end":
            reason = str(d.get("reason") or "?")
            self._phases.append((event.phase, reason))
            counts = [f"{d[k]} {k}" for k in ("findings", "facts") if k in d]
            line = f"{prefix} — phase {event.phase} terminée"
            if counts:
                line += " : " + ", ".join(counts)
            line += f" ({reason})"
            snippet = d.get("snippet")
            if self._verbose and snippet:
                line += f" | {_one_line(snippet)}"
            return line

        if kind in ("refused", "error"):
            return f"{prefix} ✖ {kind}: {_one_line(d.get('message', '?'), 200)}"

        # Kind inattendu (non couvert) : ligne générique, jamais d'exception.
        return f"{prefix} {kind}"

    # -- récap de fin de campagne ---------------------------------------

    def _summary(self, event: Event) -> str:
        d = event.data
        duration = d.get("duration_s")
        header = "═ Campagne terminée"
        if duration is not None:
            header += f" (durée {_fmt_duration(duration)})"
        header += " ═"

        tools = ", ".join(
            name if n == 1 else f"{name} x{n}" for name, n in self._tools.items()
        )
        tools_line = f"Outils exécutés : {self._tool_calls}" + (f" ({tools})" if tools else "")

        by_status = ", ".join(f"{n} {s}" for s, n in self._finding_status.most_common())
        by_severity = ", ".join(f"{n} {s}" for s, n in self._finding_severity.most_common())
        findings_line = f"Findings : {self._findings}"
        if by_status:
            findings_line += f"  ({by_status})"
        if by_severity:
            findings_line += f"  ·  Sévérité : {by_severity}"
        findings_line += f"  ·  Facts : {self._facts}"

        phases = ", ".join(f"{p} → {r}" for p, r in self._phases) or "(aucune)"
        lines = [header, tools_line, findings_line, f"Phases : {phases}"]

        where = []
        if self._events_path is not None:
            where.append(f"Journal : {self._events_path}")
        if self._report_path is not None:
            where.append(f"Rapport : {self._report_path}")
        if where:
            lines.append("  ·  ".join(where))
        return "\n".join(lines)


class JournalObserver:
    """Journal de campagne lisible, écrit au fil de l'eau (tailable pendant le run).

    Rend chaque événement — action (tool_call/result, fact, finding, phase) ET raisonnement du
    modèle (``reasoning``) — en une ligne markdown, groupée par phase. Le raisonnement est tronqué
    (``reasoning_limit``) pour rester lisible ; le JSONL en garde la version complète. Écrit +
    ``flush`` à chaque événement, pour que le fichier soit lisible avant la fin de la campagne."""

    def __init__(self, path: str | Path, reasoning_limit: int = 300) -> None:
        self._fh = open(path, "w", encoding="utf-8")
        self._limit = reasoning_limit
        self._fh.write("# Journal de campagne — Léthé\n")
        self._fh.flush()

    def emit(self, event: Event) -> None:
        line = self._format(event)
        if line:
            self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        self._fh.close()

    def _format(self, event: Event) -> str:
        d = event.data
        kind = event.kind
        it = event.iteration
        if kind == "phase_start":
            return f"\n## Phase : {event.phase}\n"
        if kind == "reasoning":
            return f"[{it}] 💭 {_one_line(d.get('text', ''), self._limit)}"
        if kind == "tool_call":
            suffix = "  (doublon bloqué)" if d.get("withheld") else ""
            return f"[{it}] 🔧 {d.get('tool', '?')}({_fmt_args(d.get('args'))}){suffix}"
        if kind == "tool_result":
            code = d.get("exit_code")
            timed_out = bool(d.get("timed_out"))
            mark = "✓" if code == 0 and not timed_out else "✗"
            extra = " (timeout)" if timed_out else ""
            return f"[{it}]    ← {d.get('tool', '?')} {mark}{extra}"
        if kind == "fact":
            label = f"{d.get('fact_kind') or d.get('type') or ''} {d.get('id', '')}".strip()
            return f"[{it}] 📝 fact: {_one_line(label or '?', 120)}"
        if kind == "finding":
            return (
                f"[{it}] 🎯 FINDING: {_one_line(d.get('title', '?'), 120)} "
                f"({d.get('status', '?')}, {d.get('severity', '?')})"
            )
        if kind == "phase_end":
            return (
                f"[{it}] — fin {event.phase} : {d.get('findings', 0)} findings, "
                f"{d.get('facts', 0)} facts ({d.get('reason', '?')})"
            )
        if kind == "campaign_end":
            return (
                f"\n---\n**Campagne terminée** — {d.get('findings', '?')} findings, "
                f"{d.get('duration_s', '?')}s"
            )
        if kind in ("refused", "error"):
            return f"[{it}] ✖ {kind}: {_one_line(d.get('message', '?'), 200)}"
        return ""  # kind non rendu (jamais d'exception)
