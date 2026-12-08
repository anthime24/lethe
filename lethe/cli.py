# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLI Léthé : point d'entrée pour les campagnes de pentest."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from lethe.campaign import Scope, run_campaign
from lethe.memory.longterm import LongTermMemory
from lethe.model.client import ModelClient
from lethe.model.context import ContextBudgetError
from lethe.observability.observer import (
    ConsoleObserver,
    FanoutObserver,
    JournalObserver,
    JsonlObserver,
    Observer,
)
from lethe.report import build_report


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="lethe",
        description="Léthé — plateforme de pentest autonome souveraine",
    )
    parser.add_argument("command", choices=["run"], help="Commande à exécuter")
    parser.add_argument("--scope", required=True, type=Path, help="Fichier JSON du scope")
    parser.add_argument("--model-url", default="http://localhost:8000/v1", help="Endpoint du modèle")
    parser.add_argument("--model-name", default="Qwen/Qwen2.5-Coder-32B-Instruct", help="Nom du modèle")
    parser.add_argument("--db-url", default=None, help="URL SQLite/PostgreSQL pour la mémoire longue")
    parser.add_argument("--max-iter", type=int, default=50, help="Kill-switch iterations")
    parser.add_argument("--report", default="report.md", type=Path, help="Chemin du rapport")
    parser.add_argument("--no-memory", action="store_true", help="Désactiver la mémoire longue")
    parser.add_argument(
        "--num-ctx", type=int, default=32768,
        help="Fenêtre de contexte du modèle en tokens (doit couvrir prompt + outils + tours ; ~19,4k minimum)",
    )
    parser.add_argument("--vault-ttl", type=int, default=86400, help="TTL du vault en secondes")
    parser.add_argument(
        "--quiet", action="store_true",
        help="Ne pas afficher le flux d'événements en direct (le journal JSONL est conservé)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Flux en direct détaillé : extraits des sorties d'outils (placeholders uniquement)",
    )
    parser.add_argument(
        "--events", type=Path, default=None,
        help="Journal d'événements JSONL (défaut : le rapport avec le suffixe .events.jsonl)",
    )
    parser.add_argument(
        "--journal", type=Path, default=None,
        help="Journal de campagne lisible (markdown, écrit au fil de l'eau ; défaut : le rapport "
             "avec le suffixe .journal.md). Montre actions + raisonnement du modèle, phase par phase.",
    )

    args = parser.parse_args()
    events_path: Path = args.events or args.report.with_suffix(".events.jsonl")
    journal_path: Path = args.journal or args.report.with_suffix(".journal.md")

    scope_data = json.loads(args.scope.read_text())
    scope = Scope(
        targets=scope_data["targets"],
        credentials=scope_data.get("credentials", {}),
        description=scope_data.get("description", ""),
        session=scope_data.get("session", {}),
    )

    model = ModelClient(
        base_url=args.model_url,
        model=args.model_name,
        num_ctx=args.num_ctx,
    )

    longterm = None
    if not args.no_memory:
        longterm = LongTermMemory(db_url=args.db_url)

    observer: Observer | None = None
    try:
        # Le journal est ouvert avant la campagne : un chemin inutilisable échoue tout de suite,
        # pas après des heures de travail. Le CLI possède l'observer et le ferme dans le finally.
        sinks: list[Observer] = []
        if not args.quiet:
            sinks.append(ConsoleObserver(
                verbose=args.verbose, events_path=events_path, report_path=args.report,
            ))
        sinks.append(JsonlObserver(events_path))
        sinks.append(JournalObserver(journal_path))
        observer = FanoutObserver(sinks)

        try:
            result = run_campaign(
                scope=scope,
                model=model,
                longterm=longterm,
                vault_ttl=args.vault_ttl,
                max_iterations=args.max_iter,
                observer=observer,
            )
        except ContextBudgetError as exc:
            # Refus du préflight : message clair (requis vs disponible), pas de traceback.
            print(f"Erreur : {exc}", file=sys.stderr)
            sys.exit(2)

        report = build_report(result, result.vault)
        args.report.write_text(report, encoding="utf-8")
        print(f"\nRapport écrit dans {args.report}")
        print(f"Journal lisible : {journal_path}")
        print(f"Findings : {len(result.findings)}")
        print(f"Leçons : {result.lessons_distilled} stockées, {result.lessons_rejected} rejetées")

    finally:
        model.close()
        if longterm:
            longterm.close()
        if observer is not None:
            observer.close()


if __name__ == "__main__":
    main()
