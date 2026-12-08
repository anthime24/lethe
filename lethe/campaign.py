# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assemblage d'une campagne de pentest autonome."""

from __future__ import annotations

import signal
import time
from dataclasses import dataclass, field

from lethe.gateway.gateway import CommandGateway
from lethe.gateway.tokenizer import tokenize
from lethe.gateway.vault import Category, PrivacyVault
from lethe.mcp.guard import ExecutionGuard
from lethe.mcp.server import McpServer
from lethe.memory.distill import distill
from lethe.memory.knowledge import KnowledgeBase
from lethe.memory.longterm import LongTermMemory
from lethe.model.client import ModelClient
from lethe.model.context import ContextBudgetError, preflight_context
from lethe.observability.events import Event
from lethe.observability.observer import NullObserver, Observer
from lethe.orchestrator.loop import CampaignState, Orchestrator
from lethe.orchestrator.qualifier import Finding

BANNER = """\
══════════════════════════════════════════════════════
⚠  USAGE AUTORISÉ UNIQUEMENT
Cette plateforme est destinée à des tests d'intrusion
AUTORISÉS sur des systèmes que vous possédez ou êtes
explicitement mandaté à tester.
══════════════════════════════════════════════════════"""


@dataclass
class Scope:
    """Périmètre de la campagne."""

    targets: list[str]
    credentials: dict[str, str] = field(default_factory=dict)
    description: str = ""
    # Session authentifiée fournie : {"cookies": {nom: valeur}, "headers": {nom: valeur}}.
    # Injectée dans les outils HTTP au bord d'exécution ; jamais vue par le modèle.
    session: dict = field(default_factory=dict)


@dataclass
class CampaignResult:
    """Résultat d'une campagne complète."""

    findings: list[Finding]
    lessons_distilled: int
    lessons_rejected: int
    vault: PrivacyVault
    duration_seconds: float


def run_campaign(
    scope: Scope,
    model: ModelClient,
    longterm: LongTermMemory | None = None,
    vault_ttl: int = 86400,
    max_iterations: int = 50,
    guard: ExecutionGuard | None = None,
    observer: Observer | None = None,
) -> CampaignResult:
    """Exécute une campagne de pentest autonome complète.

    ``observer`` reçoit les événements d'observabilité (opt-in : sans lui, ``NullObserver``). Son
    cycle de vie appartient à l'appelant : ``run_campaign`` ne le ferme jamais.
    """
    print(BANNER)
    obs = observer or NullObserver()

    vault = PrivacyVault("campaign", ttl_seconds=vault_ttl)

    # Le vault porte les creds du scope en clair : il n'est conservé (pour le rapport, puis le
    # nettoyage par l'appelant) que si la campagne se termine normalement. Toute autre sortie --
    # interruption, préflight refusé, erreur modèle/transport ou de distillation -- le purge.
    keep_vault = False
    try:
        for user, password in scope.credentials.items():
            vault.register(user, Category.USER)
            vault.register(password, Category.CRED)

        tokenized_targets: list[str] = []
        scope_hosts: list[str] = []
        for target in scope.targets:
            tok = tokenize(target, vault)
            tokenized_targets.append(tok)
            host = target.split("://")[-1].split("/")[0].split(":")[0]
            scope_hosts.append(host)

        description_tok = tokenize(scope.description, vault) if scope.description else ""

        # Session authentifiée : les valeurs sont des secrets (CRED) -- tokenisées pour le modèle
        # et les logs, réhydratées seulement dans le conteneur par McpServer._session_argv.
        session_arg: dict = {}
        cookies = scope.session.get("cookies") or {}
        if cookies:
            cookie_str = "; ".join(f"{name}={value}" for name, value in cookies.items())
            session_arg["cookie"] = vault.register(cookie_str, Category.CRED)
        session_headers = scope.session.get("headers") or {}
        session_arg["headers"] = {
            name: vault.register(value, Category.CRED) for name, value in session_headers.items()
        }

        mcp = McpServer(
            vault=vault,
            scope=scope_hosts,
            guard=guard,
            gateway=CommandGateway(),
            kb=KnowledgeBase(KnowledgeBase.default_root()),
            session=session_arg,
        )

        state = CampaignState(
            scope=tokenized_targets,
            target_description=description_tok,
            max_iterations=max_iterations,
        )

        orchestrator = Orchestrator(model=model, mcp=mcp, state=state, vault=vault, observer=obs)

        # Refus franc avant tout outil : un num_ctx trop petit tronquerait silencieusement le prompt système.
        # L'événement `refused` est émis AVANT que l'exception ne se propage (le finally purge le vault).
        try:
            preflight_context(model, mcp)
        except ContextBudgetError as exc:
            obs.emit(Event.now("refused", state.current_phase, state.iteration, message=str(exc)))
            raise

        if longterm:
            lessons = longterm.search(description_tok or " ".join(tokenized_targets), limit=5)
            if lessons:
                orchestrator.inject_lessons([
                    {"context_class": l.context_class, "weakness": l.weakness,
                     "technique": l.technique, "insight": l.insight}
                    for l in lessons
                ])

        interrupted = False

        def _sigint_handler(signum, frame):
            nonlocal interrupted
            interrupted = True

        old_handler = signal.signal(signal.SIGINT, _sigint_handler)

        t0 = time.monotonic()
        try:
            findings = orchestrator.run_campaign()
        finally:
            signal.signal(signal.SIGINT, old_handler)

        duration = time.monotonic() - t0

        lessons_distilled = 0
        lessons_rejected = 0
        if longterm and findings and not interrupted:
            lessons_distilled, lessons_rejected = distill(findings, vault, longterm)

        # Émis avant ``keep_vault = True`` : si l'observer lève, le ``finally`` purge encore le vault.
        # La phase/itération portent l'état final ; ``duration_s`` ne vit qu'ici (durée mesurée ci-dessus).
        obs.emit(Event.now(
            "campaign_end", state.current_phase, state.iteration,
            findings=len(findings), duration_s=round(duration),
        ))

        if interrupted:
            # Le vault est purgé par le ``finally`` (keep_vault reste False) ; le graphe est vidé ici.
            orchestrator.graph.clear()
        else:
            keep_vault = True

        return CampaignResult(
            findings=findings,
            lessons_distilled=lessons_distilled,
            lessons_rejected=lessons_rejected,
            vault=vault,
            duration_seconds=duration,
        )
    finally:
        if not keep_vault:
            vault.purge()
