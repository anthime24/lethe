# SPDX-License-Identifier: Apache-2.0
"""Tests du câblage CLI : --num-ctx et refus propre du préflight de contexte."""

import json
import sys

import pytest

from lethe import cli
from lethe.campaign import CampaignResult
from lethe.gateway.vault import PrivacyVault
from lethe.model.context import ContextBudgetError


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
