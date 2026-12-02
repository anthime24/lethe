# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests de l'assemblage campagne + rapport."""

import os
import signal

import pytest

from lethe.campaign import BANNER, CampaignResult, Scope, run_campaign
from lethe.gateway.vault import Category, PrivacyVault
from lethe.memory.longterm import LongTermMemory
from lethe.mcp.guard import CompletedRun
from lethe.model.context import ContextBudgetError
from lethe.orchestrator.loop import Orchestrator
from lethe.orchestrator.qualifier import Finding, FindingStatus, Severity
from lethe.report import build_report


# ---------------------------------------------------------------------------
# Mocks
# ---------------------------------------------------------------------------

class FakeModelResponse:
    def __init__(self, content="", tool_use=None, stop_reason="stop"):
        self.content = content
        self.tool_use = tool_use
        self.stop_reason = stop_reason
        self.usage = {}


class FakeModel:
    # Fenêtre confortable : le préflight de contexte lit model.num_ctx avant la boucle.
    num_ctx = 65536

    def __init__(self):
        self._calls = 0

    def complete(self, messages, tools=None):
        self._calls += 1
        return FakeModelResponse(stop_reason="stop")

    def close(self):
        pass


class FakeGuard:
    def run(self, argv, **kwargs):
        return CompletedRun(
            exit_code=0, stdout="fake output", stderr="",
            timed_out=False, duration_seconds=0.1,
        )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestBanner:
    def test_banner_contains_warning(self):
        assert "AUTORISÉ" in BANNER


class TestReport:
    def test_report_rehydrates_values(self):
        vault = PrivacyVault("test-report")
        vault.register("10.0.0.5", Category.IP_PRIVATE)
        vault.register("http://10.0.0.5:3000", Category.URL)

        findings = [
            Finding(
                title="SQLi in URL_001",
                status=FindingStatus.CONFIRMED,
                severity=Severity.HIGH,
                technique="blind on URL_001",
                evidence="GET URL_001/search?q=test → 200",
                target="URL_001",
                remediation="parameterize queries",
            ),
        ]
        result = CampaignResult(
            findings=findings,
            lessons_distilled=1,
            lessons_rejected=0,
            vault=vault,
            duration_seconds=42.0,
        )
        report = build_report(result, vault)
        assert "10.0.0.5" in report or "3000" in report
        assert "CONFIRMED" in report.lower() or "confirmed" in report

    def test_report_contains_all_findings(self):
        vault = PrivacyVault("test-report-2")
        findings = [
            Finding("F1", FindingStatus.CONFIRMED, Severity.HIGH,
                    "t1", "e1", "target1"),
            Finding("F2", FindingStatus.EXPLOITED, Severity.CRITICAL,
                    "t2", "e2", "target2"),
        ]
        result = CampaignResult(
            findings=findings, lessons_distilled=0,
            lessons_rejected=0, vault=vault, duration_seconds=10.0,
        )
        report = build_report(result, vault)
        assert "F1" in report
        assert "F2" in report


class TestCampaign:
    def test_campaign_runs_and_returns_result(self):
        scope = Scope(targets=["http://10.0.0.5:3000"], description="test")
        model = FakeModel()
        result = run_campaign(
            scope=scope,
            model=model,
            max_iterations=3,
            guard=FakeGuard(),
        )
        assert isinstance(result, CampaignResult)
        assert result.duration_seconds >= 0

    def test_campaign_with_memory(self):
        scope = Scope(targets=["http://10.0.0.5:3000"], description="test")
        model = FakeModel()
        longterm = LongTermMemory()
        result = run_campaign(
            scope=scope,
            model=model,
            longterm=longterm,
            max_iterations=3,
            guard=FakeGuard(),
        )
        assert isinstance(result, CampaignResult)
        longterm.close()

    def test_vault_is_returned(self):
        scope = Scope(targets=["http://10.0.0.5:3000"])
        model = FakeModel()
        result = run_campaign(scope=scope, model=model, max_iterations=1, guard=FakeGuard())
        assert result.vault is not None

    def test_campaign_vault_guards_model_emitted_facts(self):
        # Le vault de la campagne est câblé dans l'orchestrateur : un secret du scope que le modèle
        # recopie dans un fact est rejeté et n'atteint jamais le prompt du tour suivant.
        secret = "zorgblatt"
        seen: list[list[dict]] = []

        class FactModel(FakeModel):
            def complete(self, messages, tools=None):
                seen.append(messages)
                if len(seen) == 1:
                    return FakeModelResponse(
                        content='{"kind":"cred","data":{"password":"zorgblatt"}}',
                        stop_reason="stop",  # finish_reason d'un vrai serveur pour une réponse texte
                    )
                return FakeModelResponse(stop_reason="stop")

        scope = Scope(targets=["http://10.0.0.5:3000"], credentials={"admin": secret})
        run_campaign(scope=scope, model=FactModel(), max_iterations=3, guard=FakeGuard())
        assert len(seen) >= 2  # le fact n'a pas arrêté la phase (la boucle continue ; 2 phases)
        assert not any(secret in m["content"] for call in seen for m in call)


class TestWorkingMemoryWiring:
    def test_campaign_passes_vault_to_orchestrator_and_has_graph(self, monkeypatch):
        captured = {}

        class Spy(Orchestrator):
            def run_campaign(self):
                captured["vault"] = self._vault
                captured["has_graph"] = hasattr(self, "graph")
                return []

        monkeypatch.setattr("lethe.campaign.Orchestrator", Spy)
        res = run_campaign(Scope(targets=["http://t.example"]), model=FakeModel(), guard=FakeGuard())
        assert captured["vault"] is res.vault and captured["has_graph"]

    def test_interrupt_purges_vault_and_clears_graph(self, monkeypatch):
        # Ctrl+C pendant la campagne : le vault est purgé ET le graphe (mémoire de travail) vidé.
        captured = {}

        class Spy(Orchestrator):
            def run_campaign(self):
                captured["orch"] = self
                self.graph.add({"kind": "note", "description": "reconnaissance en cours"}, self._vault)
                captured["facts_before"] = len(self.graph.facts())
                os.kill(os.getpid(), signal.SIGINT)  # handler de run_campaign : interrupted = True
                return []

        monkeypatch.setattr("lethe.campaign.Orchestrator", Spy)
        res = run_campaign(Scope(targets=["http://t.example"]), model=FakeModel(), guard=FakeGuard())
        assert captured["facts_before"] == 1
        assert captured["orch"].graph.facts() == []
        assert res.vault.is_expired()

    def test_no_interrupt_keeps_vault_and_graph(self, monkeypatch):
        captured = {}

        class Spy(Orchestrator):
            def run_campaign(self):
                captured["orch"] = self
                self.graph.add({"kind": "note", "description": "reconnaissance en cours"}, self._vault)
                return []

        monkeypatch.setattr("lethe.campaign.Orchestrator", Spy)
        res = run_campaign(Scope(targets=["http://t.example"]), model=FakeModel(), guard=FakeGuard())
        assert len(captured["orch"].graph.facts()) == 1
        assert not res.vault.is_expired()


class TestPreflightRefusal:
    def test_too_small_num_ctx_raises_and_purges_vault(self, monkeypatch):
        # Le vault contient déjà les creds enregistrés au moment du préflight : un refus de
        # démarrer ne doit pas les laisser en mémoire.
        created: list[PrivacyVault] = []

        class SpyVault(PrivacyVault):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                created.append(self)

        monkeypatch.setattr("lethe.campaign.PrivacyVault", SpyVault)

        class TinyModel(FakeModel):
            num_ctx = 1024

        scope = Scope(targets=["http://10.0.0.5:3000"], credentials={"admin": "zorgblatt"})
        with pytest.raises(ContextBudgetError, match="num_ctx trop petit"):
            run_campaign(scope=scope, model=TinyModel(), guard=FakeGuard())

        assert len(created) == 1
        assert created[0].is_expired()


class TestAbnormalExitPurge:
    def test_exception_from_orchestrator_purges_vault_and_restores_sigint(self, monkeypatch):
        # Une erreur modèle/transport (autre que SIGINT ou préflight) ne doit pas laisser les creds
        # du scope en clair dans le vault jusqu'au TTL : purge avant la propagation de l'exception.
        created: list[PrivacyVault] = []

        class SpyVault(PrivacyVault):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                created.append(self)

        class Boom(Orchestrator):
            def run_campaign(self):
                raise RuntimeError("transport down")

        monkeypatch.setattr("lethe.campaign.PrivacyVault", SpyVault)
        monkeypatch.setattr("lethe.campaign.Orchestrator", Boom)
        handler_before = signal.getsignal(signal.SIGINT)

        scope = Scope(targets=["http://10.0.0.5:3000"], credentials={"admin": "zorgblatt"})
        with pytest.raises(RuntimeError, match="transport down"):
            run_campaign(scope=scope, model=FakeModel(), guard=FakeGuard())

        assert len(created) == 1
        assert created[0].is_expired()
        assert signal.getsignal(signal.SIGINT) is handler_before

    def test_exception_from_distill_purges_vault(self, monkeypatch):
        # Même garantie si la distillation (après la boucle) lève : le vault est purgé.
        created: list[PrivacyVault] = []

        class SpyVault(PrivacyVault):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                created.append(self)

        class OneFinding(Orchestrator):
            def run_campaign(self):
                return [Finding("F1", FindingStatus.CONFIRMED, Severity.HIGH, "t", "e", "target")]

        def bad_distill(findings, vault, longterm):
            raise RuntimeError("distill failed")

        monkeypatch.setattr("lethe.campaign.PrivacyVault", SpyVault)
        monkeypatch.setattr("lethe.campaign.Orchestrator", OneFinding)
        monkeypatch.setattr("lethe.campaign.distill", bad_distill)

        longterm = LongTermMemory()
        try:
            with pytest.raises(RuntimeError, match="distill failed"):
                run_campaign(
                    scope=Scope(targets=["http://t.example"], credentials={"admin": "zorgblatt"}),
                    model=FakeModel(), longterm=longterm, guard=FakeGuard(),
                )
        finally:
            longterm.close()

        assert len(created) == 1
        assert created[0].is_expired()
