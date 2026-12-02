# SPDX-License-Identifier: Apache-2.0
"""JournalObserver : un journal de campagne lisible, écrit au fil de l'eau.

Transforme chaque événement (action ou raisonnement) en une ligne markdown lisible, groupée par
phase, écrite immédiatement (tailable pendant le run). Le raisonnement du modèle (événement
``reasoning``) est tronqué pour rester lisible ; le JSONL en garde la version complète.
"""

from lethe.observability.events import EVENT_KINDS, Event
from lethe.observability.observer import JournalObserver


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def test_reasoning_is_a_registered_event_kind():
    assert "reasoning" in EVENT_KINDS
    # Event.now ne lève pas pour ce kind
    Event.now("reasoning", "recon", 1, text="je réfléchis")


def test_journal_renders_actions_and_thought_grouped_by_phase(tmp_path):
    p = tmp_path / "journal.md"
    obs = JournalObserver(p)
    obs.emit(Event.now("phase_start", "recon", 1))
    obs.emit(Event.now("reasoning", "recon", 3, text="je cartographie le contenu avant d'exploiter"))
    obs.emit(Event.now("tool_call", "recon", 3, tool="feroxbuster", args={"target": "URL_001"}))
    obs.emit(Event.now("tool_result", "recon", 3, tool="feroxbuster", exit_code=0))
    obs.emit(Event.now("fact", "recon", 8, fact_kind="service", id="service-001"))
    obs.emit(Event.now("finding", "recon", 13, title="SQLi sur q", status="confirmed", severity="high"))
    obs.close()
    txt = _read(p)
    assert "## " in txt and "recon" in txt  # phase en titre
    assert "💭" in txt and "cartographie" in txt  # la pensée
    assert "feroxbuster" in txt  # l'action
    assert "service-001" in txt  # le fact
    assert "SQLi sur q" in txt  # le finding


def test_tool_result_shows_success_and_failure_marks(tmp_path):
    p = tmp_path / "j.md"
    obs = JournalObserver(p)
    obs.emit(Event.now("tool_result", "recon", 1, tool="nuclei", exit_code=0))
    obs.emit(Event.now("tool_result", "recon", 2, tool="sqlmap", exit_code=1))
    obs.close()
    txt = _read(p)
    assert "✓" in txt and "✗" in txt


def test_reasoning_is_truncated_in_the_journal(tmp_path):
    p = tmp_path / "j.md"
    obs = JournalObserver(p, reasoning_limit=50)
    obs.emit(Event.now("reasoning", "recon", 1, text="x" * 500))
    obs.close()
    line = next(l for l in _read(p).splitlines() if "💭" in l)
    assert len(line) < 120  # tronqué, pas 500 caractères


def test_journal_is_written_incrementally_before_close(tmp_path):
    p = tmp_path / "j.md"
    obs = JournalObserver(p)
    obs.emit(Event.now("tool_call", "recon", 1, tool="whatweb", args={"target": "URL_001"}))
    # lisible AVANT close (écrit au fil de l'eau)
    assert "whatweb" in _read(p)
    obs.close()


def test_unknown_event_kind_does_not_crash_journal(tmp_path):
    p = tmp_path / "j.md"
    obs = JournalObserver(p)
    obs.emit(Event.now("campaign_end", "recon", 30, findings=0, duration_s=143))
    obs.close()
    assert "143" in _read(p)
