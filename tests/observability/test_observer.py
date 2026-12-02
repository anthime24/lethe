# SPDX-License-Identifier: AGPL-3.0-or-later
import io
import json

from lethe.observability.events import EVENT_KINDS, Event
from lethe.observability.observer import (
    ConsoleObserver,
    FanoutObserver,
    JsonlObserver,
    NullObserver,
    RecordingObserver,
)


def test_jsonl_writes_one_valid_json_per_line_and_flushes(tmp_path):
    p = tmp_path / "e.jsonl"; obs = JsonlObserver(p)
    obs.emit(Event.now("tool_call", phase="web", iteration=1, tool="httpx", args={"target":"URL_001"}))
    # durabilité : lisible AVANT close (flush par ligne)
    line = p.read_text().splitlines()[0]; assert json.loads(line)["tool"] == "httpx"
    obs.close()


def test_console_compact_line_per_event(capsys):
    obs = ConsoleObserver()
    obs.emit(Event.now("tool_call", phase="web", iteration=3, tool="whatweb", args={"target":"URL_001"}))
    out = capsys.readouterr().out
    assert "whatweb" in out and "URL_001" in out and out.count("\n") == 1


def test_console_summary_on_campaign_end(capsys):
    obs = ConsoleObserver()
    for e in [Event.now("tool_call",phase="web",iteration=1,tool="httpx",args={}),
              Event.now("finding",phase="web",iteration=2,title="XSS",status="confirmed",severity="high"),
              Event.now("campaign_end",phase="web",iteration=2,findings=1,duration_s=92)]:
        obs.emit(e)
    out = capsys.readouterr().out
    assert "1" in out and "confirmed" in out and "92" in out  # récap dérivé des compteurs


def test_verbose_adds_snippet(capsys):
    ConsoleObserver(verbose=True).emit(Event.now("tool_result",phase="web",iteration=1,tool="httpx",exit_code=0,output_snippet="URL_001 [200 OK]"))
    assert "200 OK" in capsys.readouterr().out


def test_fanout_relays_to_all():
    r1, r2 = RecordingObserver(), RecordingObserver()
    FanoutObserver([r1, r2]).emit(Event.now("phase_start", phase="web", iteration=0))
    assert len(r1.events) == 1 and len(r2.events) == 1


# --- au-delà du brief -------------------------------------------------------


def test_null_observer_is_a_noop(capsys):
    obs = NullObserver()
    obs.emit(Event.now("phase_start", phase="web", iteration=0))
    obs.close()
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_jsonl_keeps_non_ascii_and_close_is_idempotent(tmp_path):
    p = tmp_path / "e.jsonl"
    obs = JsonlObserver(p)
    obs.emit(Event.now("finding", phase="web", iteration=1, title="Injection éàü"))
    obs.close()
    obs.close()  # ne lève pas
    raw = p.read_text(encoding="utf-8")
    assert "éàü" in raw and "\\u" not in raw
    assert json.loads(raw.splitlines()[0])["title"] == "Injection éàü"


def test_jsonl_one_line_per_event_in_order(tmp_path):
    p = tmp_path / "e.jsonl"
    obs = JsonlObserver(str(p))  # accepte aussi un str
    for i in range(3):
        obs.emit(Event.now("tool_call", phase="web", iteration=i, tool="httpx", args={}))
    obs.close()
    rows = [json.loads(line) for line in p.read_text().splitlines()]
    assert [r["iteration"] for r in rows] == [0, 1, 2]
    assert all(r["kind"] == "tool_call" for r in rows)


def test_recording_observer_keeps_events_in_order():
    rec = RecordingObserver()
    a = Event.now("phase_start", phase="web", iteration=0)
    b = Event.now("phase_end", phase="web", iteration=1, reason="stop")
    rec.emit(a); rec.emit(b); rec.close()
    assert rec.events == [a, b]


def test_fanout_close_relays_to_all():
    class Closing:
        def __init__(self):
            self.closed = False
        def emit(self, event):
            pass
        def close(self):
            self.closed = True

    c1, c2 = Closing(), Closing()
    FanoutObserver([c1, c2]).close()
    assert c1.closed and c2.closed


def test_console_every_kind_is_one_line_and_tolerates_missing_fields(capsys):
    obs = ConsoleObserver()
    for kind in sorted(EVENT_KINDS - {"campaign_end"}):
        obs.emit(Event.now(kind, phase="web", iteration=1))  # aucune donnée optionnelle
    out = capsys.readouterr().out
    assert out.count("\n") == len(EVENT_KINDS) - 1
    # campaign_end sans donnée ne plante pas non plus
    obs.emit(Event.now("campaign_end", phase="web", iteration=1))
    assert capsys.readouterr().out.strip() != ""


def test_console_line_stays_single_line_with_newlines_in_values(capsys):
    obs = ConsoleObserver(verbose=True)
    obs.emit(Event.now("tool_result", phase="web", iteration=1, tool="httpx", exit_code=0,
                       output_snippet="line1\nline2\n  line3"))
    obs.emit(Event.now("finding", phase="web", iteration=1, title="a\nb", status="confirmed", severity="low"))
    assert capsys.readouterr().out.count("\n") == 2


def test_console_hides_snippet_unless_verbose(capsys):
    ConsoleObserver().emit(Event.now("tool_result", phase="web", iteration=1, tool="httpx", exit_code=0,
                                     output_snippet="URL_001 [200 OK]"))
    out = capsys.readouterr().out
    assert "httpx" in out and "200 OK" not in out


def test_console_tool_result_flags_failure_timeout_and_withheld(capsys):
    obs = ConsoleObserver()
    obs.emit(Event.now("tool_result", phase="web", iteration=1, tool="nmap", exit_code=1, timed_out=True,
                       withheld=True))
    out = capsys.readouterr().out
    assert "nmap" in out and "timeout" in out and "withheld" in out and "1" in out


def test_console_finding_fact_and_phase_lines(capsys):
    obs = ConsoleObserver()
    obs.emit(Event.now("finding", phase="web", iteration=2, title="XSS", status="unconfirmed", severity="high"))
    obs.emit(Event.now("fact", phase="web", iteration=2, id="URL_002"))
    obs.emit(Event.now("phase_end", phase="web", iteration=4, findings=2, facts=5, reason="max_iterations"))
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert "XSS" in lines[0] and "unconfirmed" in lines[0]
    assert "URL_002" in lines[1]
    assert "web" in lines[2] and "2" in lines[2] and "5" in lines[2] and "max_iterations" in lines[2]


def test_console_phase_end_snippet_only_when_verbose(capsys):
    ev = Event.now("phase_end", phase="web", iteration=3, findings=0, facts=0,
                   reason="unparsed_content", snippet="le modèle a répondu du texte")
    ConsoleObserver().emit(ev)
    quiet = capsys.readouterr().out
    ConsoleObserver(verbose=True).emit(ev)
    verbose = capsys.readouterr().out
    assert "unparsed_content" in quiet and "répondu" not in quiet
    assert "unparsed_content" in verbose and "répondu" in verbose


def test_console_summary_is_derived_from_counters(capsys):
    obs = ConsoleObserver(events_path="rapport.events.jsonl", report_path="rapport.md")
    for tool in ["whatweb", "httpx", "httpx"]:
        obs.emit(Event.now("tool_call", phase="web", iteration=1, tool=tool, args={}))
    obs.emit(Event.now("finding", phase="web", iteration=2, title="XSS", status="confirmed", severity="high"))
    obs.emit(Event.now("finding", phase="web", iteration=2, title="SQLi", status="unconfirmed", severity="high"))
    obs.emit(Event.now("finding", phase="web", iteration=3, title="Info", status="confirmed", severity="low"))
    for i in range(4):
        obs.emit(Event.now("fact", phase="web", iteration=3, id=f"URL_00{i}"))
    obs.emit(Event.now("phase_end", phase="recon", iteration=2, reason="phase_complete"))
    obs.emit(Event.now("phase_end", phase="web", iteration=9, reason="max_iterations"))
    capsys.readouterr()  # ne garder que le résumé
    obs.emit(Event.now("campaign_end", phase="web", iteration=9, findings=3, duration_s=92))
    out = capsys.readouterr().out
    assert "92" in out
    assert "3" in out and "whatweb" in out and "httpx" in out  # 3 appels d'outils
    assert "2 confirmed" in out and "1 unconfirmed" in out
    assert "2 high" in out and "1 low" in out
    assert "4" in out  # facts
    assert "recon" in out and "phase_complete" in out and "max_iterations" in out
    assert "rapport.events.jsonl" in out and "rapport.md" in out
    assert len(out.splitlines()) <= 8  # récap compact


def test_console_survives_non_utf8_stream():
    buf = io.TextIOWrapper(io.BytesIO(), encoding="ascii", errors="strict")
    obs = ConsoleObserver(stream=buf)
    obs.emit(Event.now("tool_call", phase="web", iteration=1, tool="httpx", args={"target": "URL_001"}))
    obs.emit(Event.now("finding", phase="web", iteration=1, title="XSS", status="confirmed", severity="high"))
    obs.emit(Event.now("campaign_end", phase="web", iteration=1, duration_s=1))  # ne lève pas
    buf.flush()
    assert b"httpx" in buf.buffer.getvalue()


# --- FanoutObserver résilient : un sink cassé dégrade, ne tue jamais la campagne ---------------


class _Broken:
    """Sink dont emit ET close lèvent (disque plein, flux fermé...)."""

    def emit(self, event):
        raise OSError("disk full")

    def close(self):
        raise OSError("already gone")


def test_fanout_emit_survives_a_failing_sink_and_still_feeds_the_others(capsys):
    before, after = RecordingObserver(), RecordingObserver()
    fan = FanoutObserver([before, _Broken(), after])
    e1 = Event.now("phase_start", phase="web", iteration=0)
    e2 = Event.now("phase_end", phase="web", iteration=1, reason="stop")
    fan.emit(e1)  # ne lève pas
    fan.emit(e2)
    assert before.events == [e1, e2] and after.events == [e1, e2]  # le sink APRÈS le cassé reçoit tout
    # La dégradation est signalée (stderr), une seule fois par sink : pas de spam par événement.
    err = capsys.readouterr().err
    assert err.count("_Broken") == 1 and "disk full" in err


def test_fanout_close_closes_every_sink_even_when_one_fails():
    class Closing:
        closed = False

        def emit(self, event):
            pass

        def close(self):
            self.closed = True

    c1, c2 = Closing(), Closing()
    FanoutObserver([c1, _Broken(), c2]).close()  # ne lève pas
    assert c1.closed and c2.closed


def test_fanout_does_not_swallow_keyboard_interrupt():
    class Interrupting:
        def emit(self, event):
            raise KeyboardInterrupt

        def close(self):
            pass

    import pytest

    with pytest.raises(KeyboardInterrupt):
        FanoutObserver([Interrupting()]).emit(Event.now("phase_start", phase="web", iteration=0))


def test_fanout_with_a_dead_jsonl_file_keeps_the_campaign_alive(tmp_path):
    # Cas réel : le fichier JSONL est fermé sous les pieds du sink (ValueError à l'écriture).
    path = tmp_path / "e.jsonl"
    jsonl, rec = JsonlObserver(path), RecordingObserver()
    fan = FanoutObserver([jsonl, rec])
    jsonl.close()
    fan.emit(Event.now("phase_start", phase="web", iteration=0))
    fan.close()
    assert len(rec.events) == 1
