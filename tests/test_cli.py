# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests du câblage CLI : --num-ctx, refus propre du préflight, flags d'observabilité."""

import json
import sys

import pytest

from lethe import cli
from lethe.campaign import CampaignResult
from lethe.gateway.vault import PrivacyVault
from lethe.model.context import ContextBudgetError
from lethe.observability.events import Event
from lethe.observability.observer import JsonlObserver


class SpyModelClient:
    """Remplace ModelClient : enregistre les arguments, n'ouvre aucun socket."""

    instances: list["SpyModelClient"] = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.closed = False
        SpyModelClient.instances.append(self)

    def close(self):
        self.closed = True


@pytest.fixture
def scope_file(tmp_path):
    p = tmp_path / "scope.json"
    p.write_text(json.dumps({"targets": ["http://10.0.0.5:3000"]}))
    return p


@pytest.fixture(autouse=True)
def _spy_model_client(monkeypatch):
    SpyModelClient.instances = []
    monkeypatch.setattr(cli, "ModelClient", SpyModelClient)


def _run_cli(monkeypatch, scope_file, tmp_path, *extra):
    argv = ["lethe", "run", "--scope", str(scope_file), "--no-memory",
            "--report", str(tmp_path / "report.md"), *extra]
    monkeypatch.setattr(sys, "argv", argv)
    cli.main()


def _ok_campaign(**kwargs):
    return CampaignResult(findings=[], lessons_distilled=0, lessons_rejected=0,
                          vault=PrivacyVault("cli-test"), duration_seconds=0.0)


def test_num_ctx_defaults_to_32768(monkeypatch, scope_file, tmp_path):
    monkeypatch.setattr(cli, "run_campaign", _ok_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path)
    assert SpyModelClient.instances[0].kwargs["num_ctx"] == 32768


def test_num_ctx_flag_is_threaded_to_model_client(monkeypatch, scope_file, tmp_path):
    monkeypatch.setattr(cli, "run_campaign", _ok_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path, "--num-ctx", "65536")
    assert SpyModelClient.instances[0].kwargs["num_ctx"] == 65536


def test_context_budget_error_exits_cleanly(monkeypatch, scope_file, tmp_path, capsys):
    def refuse(**kwargs):
        raise ContextBudgetError("num_ctx trop petit : requis 20000 tokens, disponible 8192 — augmentez num_ctx")

    monkeypatch.setattr(cli, "run_campaign", refuse)
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, scope_file, tmp_path, "--num-ctx", "8192")

    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "num_ctx trop petit" in err and "requis 20000" in err
    assert "Traceback" not in err
    assert SpyModelClient.instances[0].closed  # le finally ferme toujours le client
    assert not (tmp_path / "report.md").exists()


# --- Observabilité : --quiet / --verbose / --events -----------------------------------------------


def _emitting_campaign(**kwargs):
    """Faux run_campaign : émet quelques événements via l'observer reçu, comme la vraie campagne."""
    obs = kwargs["observer"]
    obs.emit(Event.now("phase_start", "recon", 0))
    obs.emit(Event.now("tool_call", "recon", 1, tool="httpx", args={"target": "URL_001"}))
    obs.emit(Event.now("tool_result", "recon", 1, tool="httpx", exit_code=0, timed_out=False,
                       withheld=[], output_snippet="URL_001 SNIPPET-MARKER"))
    obs.emit(Event.now("campaign_end", "recon", 1, findings=0, duration_s=3))
    return _ok_campaign()


def _events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_default_run_streams_console_and_writes_jsonl_next_to_report(
    monkeypatch, scope_file, tmp_path, capsys
):
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path)
    out = capsys.readouterr().out
    assert "httpx" in out and "Campagne terminée" in out  # flux live + récap
    assert "SNIPPET-MARKER" not in out  # le snippet n'apparait qu'avec -v
    assert str(tmp_path / "report.events.jsonl") in out  # le récap dit où est le journal
    rows = _events(tmp_path / "report.events.jsonl")  # défaut dérivé de --report
    assert [r["kind"] for r in rows] == ["phase_start", "tool_call", "tool_result", "campaign_end"]


def test_events_path_defaults_from_report_name(monkeypatch, scope_file, tmp_path):
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    monkeypatch.setattr(sys, "argv", ["lethe", "run", "--scope", str(scope_file), "--no-memory",
                                      "--report", str(tmp_path / "rapport.md")])
    cli.main()
    assert (tmp_path / "rapport.events.jsonl").exists()
    assert not (tmp_path / "report.events.jsonl").exists()


def test_events_flag_overrides_the_default_path(monkeypatch, scope_file, tmp_path):
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    custom = tmp_path / "custom.jsonl"
    _run_cli(monkeypatch, scope_file, tmp_path, "--events", str(custom))
    assert custom.exists() and len(_events(custom)) == 4
    assert not (tmp_path / "report.events.jsonl").exists()


def test_quiet_silences_the_event_stream_but_keeps_jsonl(monkeypatch, scope_file, tmp_path, capsys):
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path, "--quiet")
    out = capsys.readouterr().out
    assert "httpx" not in out and "Campagne terminée" not in out  # plus de flux d'événements
    assert "Rapport écrit dans" in out  # les lignes finales du CLI restent
    assert len(_events(tmp_path / "report.events.jsonl")) == 4  # le journal reste complet


def test_verbose_shows_output_snippets_on_the_console(monkeypatch, scope_file, tmp_path, capsys):
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path, "-v")
    assert "SNIPPET-MARKER" in capsys.readouterr().out


def test_long_verbose_flag_is_equivalent(monkeypatch, scope_file, tmp_path, capsys):
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path, "--verbose")
    assert "SNIPPET-MARKER" in capsys.readouterr().out


def test_quiet_wins_over_verbose_for_the_console(monkeypatch, scope_file, tmp_path, capsys):
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path, "--quiet", "-v")
    assert "SNIPPET-MARKER" not in capsys.readouterr().out
    assert len(_events(tmp_path / "report.events.jsonl")) == 4


def test_observer_is_closed_after_a_normal_run(monkeypatch, scope_file, tmp_path):
    closed = []

    class SpyJsonl(JsonlObserver):
        def close(self):
            closed.append(True)
            super().close()

    monkeypatch.setattr(cli, "JsonlObserver", SpyJsonl)
    monkeypatch.setattr(cli, "run_campaign", _emitting_campaign)
    _run_cli(monkeypatch, scope_file, tmp_path)
    assert closed == [True]


def test_observer_is_closed_even_when_the_campaign_raises(monkeypatch, scope_file, tmp_path):
    closed = []

    class SpyJsonl(JsonlObserver):
        def close(self):
            closed.append(True)
            super().close()

    def boom(**kwargs):
        kwargs["observer"].emit(Event.now("phase_start", "recon", 0))
        raise RuntimeError("transport down")

    monkeypatch.setattr(cli, "JsonlObserver", SpyJsonl)
    monkeypatch.setattr(cli, "run_campaign", boom)
    with pytest.raises(RuntimeError, match="transport down"):
        _run_cli(monkeypatch, scope_file, tmp_path)
    assert closed == [True]
    assert SpyModelClient.instances[0].closed
    assert [r["kind"] for r in _events(tmp_path / "report.events.jsonl")] == ["phase_start"]


def test_preflight_refusal_is_journaled_end_to_end(monkeypatch, scope_file, tmp_path, capsys):
    # CLI + vraie run_campaign : un num_ctx minuscule produit un `refused` dans le JSONL et sur la
    # console, puis le refus propre (code 2) -- sans toucher au réseau.
    class TinyModel(SpyModelClient):
        num_ctx = 128
        max_tokens = 4096

    monkeypatch.setattr(cli, "ModelClient", TinyModel)
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, scope_file, tmp_path)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "refused" in captured.out and "num_ctx trop petit" in captured.err
    rows = _events(tmp_path / "report.events.jsonl")
    assert [r["kind"] for r in rows] == ["refused"]
    assert "num_ctx trop petit" in rows[0]["message"]
    assert not (tmp_path / "report.md").exists()
