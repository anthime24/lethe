<!-- SPDX-License-Identifier: Apache-2.0 -->

# Léthé

**Plateforme de pentest autonome, souveraine, pilotée par IA locale.**

> ⚠️ **Usage autorisé uniquement.** Léthé est destiné exclusivement à des tests
> d'intrusion **autorisés** : une infrastructure que vous possédez, ou que vous
> êtes explicitement mandaté à tester. Toute autre utilisation est interdite.

Léthé fait tourner une campagne de pentest de bout en bout sur un modèle de
langage **local**, sans qu'aucune donnée identifiante (IP, hôtes, domaines,
identifiants) ne quitte le périmètre de l'opérateur. Le modèle ne raisonne que
sur des **placeholders** ; les vraies valeurs vivent dans un vault éphémère et ne
sont réhydratées qu'au moment d'exécuter un outil, dans un conteneur isolé.

Entre deux campagnes, la mémoire ne conserve que des **leçons dé-identifiées**,
vérifiées automatiquement : aucune valeur réelle ne survit.

## Documentation

- Conception : [`docs/design/2026-11-12-plateforme-pentest-autonome-souveraine-design.md`](docs/design/2026-11-12-plateforme-pentest-autonome-souveraine-design.md)
- Plan d'implémentation : [`docs/plans/2026-11-12-lethe-v1-web.md`](docs/plans/2026-11-12-lethe-v1-web.md)

## Licence

[Apache-2.0](LICENSE). Réimplémentation clean-room ; aucun code tiers emprunté.
