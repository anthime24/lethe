# SPDX-License-Identifier: Apache-2.0
"""Boucle d'orchestration : le modèle choisit les outils, l'orchestrateur exécute."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from lethe.orchestrator.qualifier import Finding, FindingStatus, qualify
from lethe.orchestrator.roles import Role, load_role


@dataclass
class CampaignState:
    """État d'une campagne en cours."""

    scope: list[str]
    target_description: str
    findings: list[Finding] = field(default_factory=list)
    tool_history: list[dict] = field(default_factory=list)
    current_phase: str = "recon"
    max_iterations: int = 50
    iteration: int = 0
    lessons: list[dict] = field(default_factory=list)


class Orchestrator:
    """Boucle modèle <-> MCP."""

    def __init__(
        self,
        model: object,
        mcp: object,
        state: CampaignState,
        context_budget: int = 24000,
    ) -> None:
        self._model = model
        self._mcp = mcp
        self.state = state
        self._context_budget = context_budget

    def _build_messages(self, role: Role) -> list[dict]:
        system = f"{role.system_prompt}\n\n{role.methodology}"
        if self.state.lessons:
            system += "\n\n## Leçons de campagnes précédentes\n"
            for lesson in self.state.lessons:
                system += f"- {json.dumps(lesson, ensure_ascii=False)}\n"

        messages: list[dict] = [{"role": "system", "content": system}]

        state_summary = (
            f"Phase: {self.state.current_phase}\n"
            f"Scope: {', '.join(self.state.scope)}\n"
            f"Target: {self.state.target_description}\n"
            f"Findings so far: {len(self.state.findings)}\n"
        )
        messages.append({"role": "user", "content": state_summary})

        tail = self.state.tool_history[-10:]
        for entry in tail:
            messages.append({"role": "assistant", "content": json.dumps(entry.get("call", {}))})
            messages.append({"role": "user", "content": entry.get("output", "")[:4000]})

        messages.append({"role": "user", "content": "Continue. Call a tool, report a finding, or say PHASE_COMPLETE / STOP."})
        return messages

    def _parse_finding(self, text: str) -> Finding | None:
        try:
            data = json.loads(text)
            if isinstance(data, dict) and "title" in data and "evidence" in data:
                return qualify(data)
        except (json.JSONDecodeError, ValueError, KeyError):
            pass
        return None

    def run_phase(self, role_name: str) -> list[Finding]:
        role = load_role(role_name)
        self.state.current_phase = role.phase
        phase_findings: list[Finding] = []

        while self.state.iteration < self.state.max_iterations:
            self.state.iteration += 1

            messages = self._build_messages(role)
            tools = self._mcp.list_tools()
            response = self._model.complete(messages, tools=tools)

            if hasattr(response, "tool_use") and response.tool_use:
                tool_call = response.tool_use
                tool_name = tool_call.get("name", "") if isinstance(tool_call, dict) else getattr(tool_call, "name", "")
                tool_args = tool_call.get("args", {}) if isinstance(tool_call, dict) else getattr(tool_call, "args", {})

                result = self._mcp.run_tool(tool_name, tool_args)
                self.state.tool_history.append({
                    "call": {"name": tool_name, "args": tool_args},
                    "output": result.get("output", ""),
                })
                continue

            content = getattr(response, "content", "") or ""
            stop_reason = getattr(response, "stop_reason", "stop")

            if "STOP" in content or stop_reason == "stop":
                break
            if "PHASE_COMPLETE" in content:
                break

            finding = self._parse_finding(content)
            if finding:
                self.state.findings.append(finding)
                phase_findings.append(finding)
                continue

            break

        return phase_findings

    def run_campaign(self) -> list[Finding]:
        all_findings: list[Finding] = []
        for phase in ("web",):
            findings = self.run_phase(phase)
            all_findings.extend(findings)
        return all_findings

    def inject_lessons(self, lessons: list[dict]) -> None:
        self.state.lessons.extend(lessons)
