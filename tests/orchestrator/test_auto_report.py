# SPDX-License-Identifier: AGPL-3.0-or-later
"""Auto-report sur preuve (Mur C) : un verdict confirmé déclenche un finding émis par
l'orchestrateur lui-même, sans dépendre de la discipline du modèle, et dédupliqué."""

from lethe.gateway.vault import PrivacyVault
from lethe.orchestrator.loop import Orchestrator
from lethe.orchestrator.qualifier import FindingStatus
from tests.orchestrator.test_loop_facts import _ScriptedModel, _state

# L'evidence contient « GET parameter 'id' is vulnerable » : le marqueur de requête « GET »
# satisfait la discipline de qualify (pas de rétrogradation CONFIRMED -> UNCONFIRMED).
_SQLMAP_SUMMARY = (
    "GET parameter 'id' is vulnerable.\n"
    "Parameter: id (GET)\n"
    "Type: boolean-based blind\n"
    "Payload: id=1' OR NOT 6220=6220#&Submit=Submit\n"
    "back-end DBMS: MySQL (MariaDB fork)"
)


class _VerdictMcp:
    def __init__(self, verdict):
        self._verdict = verdict

    def list_tools(self):
        return [{"name": "sqlmap", "description": "x", "parameters": {"type": "object"}}]

    def run_tool(self, name, args):  # noqa: ARG002
        return {"output": "…", "exit_code": 0, "verdict": self._verdict}


def _orch(verdict):
    return Orchestrator(_ScriptedModel([]), _VerdictMcp(verdict), _state(), vault=PrivacyVault("t"))


def test_confirmed_verdict_auto_reports_a_finding():
    orch = _orch({"confirmed": True, "summary": _SQLMAP_SUMMARY, "severity": "high"})
    orch._execute_tool("sqlmap", {"url": "URL_019"})
    assert len(orch.state.findings) == 1
    finding = orch.state.findings[0]
    assert finding.status == FindingStatus.CONFIRMED
    assert finding.severity.value == "high"
    assert "boolean-based blind" in finding.evidence


def test_negative_verdict_reports_nothing():
    orch = _orch({"confirmed": False, "summary": "", "severity": ""})
    orch._execute_tool("sqlmap", {"url": "URL_019"})
    assert orch.state.findings == []


def test_missing_verdict_reports_nothing():
    orch = Orchestrator(
        _ScriptedModel([]), _VerdictMcp({}), _state(), vault=PrivacyVault("t")
    )
    # run_tool renvoie {} comme verdict -> rien
    orch._execute_tool("sqlmap", {"url": "URL_019"})
    assert orch.state.findings == []


def test_auto_report_is_deduplicated():
    orch = _orch({"confirmed": True, "summary": _SQLMAP_SUMMARY, "severity": "high"})
    orch._execute_tool("sqlmap", {"url": "URL_019"})
    orch._execute_tool("sqlmap", {"url": "URL_019", "flags": "--level=5"})  # même preuve
    assert len(orch.state.findings) == 1
