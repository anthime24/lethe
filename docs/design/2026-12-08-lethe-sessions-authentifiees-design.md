<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Léthé — Sessions authentifiées + extraction de verdict + auto-report (design)

Date : 2026-12-08. Auteur : Antonin Amouyal (assisté).

## Intention & pourquoi

Léthé enchaîne la vraie chaîne de pentest (reco → découverte → exploitation) mais
**n'a jamais produit de finding confirmé**. Le benchmark (2026-12-02) l'attribuait à un
« mur du reporting ». Les preuves recueillies le 2026-12-08 montrent autre chose :

1. **Mur A — l'exploitation tire à blanc.** DVWA renvoie `302 → login.php` ; les appels
   sqlmap se font **sans cookie de session**. sqlmap teste donc la page de login. Preuve :
   avec une session (`PHPSESSID` + `security=low`) injectée à la main via la toolbox,
   sqlmap confirme l'injection **en ~1 s** : `GET parameter 'id' is vulnerable`,
   `boolean-based blind`, `Payload: id=1' OR NOT 6220=6220#`, `back-end DBMS: MySQL`.
2. **Mur B — le verdict est masqué.** `output_snippet` est tronqué en tête (loop.py:476),
   ne capturant que la bannière ASCII de sqlmap, pas sa conclusion. Le modèle (et le log)
   ne voient donc jamais la preuve.

L'objectif de ce lot : **produire un finding confirmé de bout en bout sur DVWA/Mutillidae**,
sans dépendre de la discipline du modèle, tout en respectant l'invariant de confidentialité.

## Objectifs

- G1. Exécuter les outils HTTP/exploitation **avec une session authentifiée** fournie dans
  le `scope` (cookies et/ou en-têtes), injectée par Léthé, jamais par le modèle.
- G2. **Remonter le verdict** d'un outil (sqlmap/nuclei) en tête de la sortie rendue au
  modèle et dans le log, au lieu d'une bannière tronquée.
- G3. **Auto-report sur preuve** : quand le verdict indique une faille confirmée, Léthé émet
  lui-même un `report_finding` (chemin `_record_finding`), de façon déterministe et dédupliquée.
- G4. Un finding confirmé sur DVWA via `lethe run` avec un `scope` portant la session.

## Non-objectifs / anti-objectifs

- **Auto-login (approche B)** : Léthé ne se connecte pas lui-même (pas de gestion CSRF ni de
  flux de login par appli). La session est **fournie**. Extension future, par cible.
- Pas de rafraîchissement de session (expiration gérée par l'opérateur pour ce lot).
- Pas de nouvelle heuristique d'exploitation : on ne change pas ce que le modèle lance.
- **Anti-objectif** : aucune valeur de session en clair dans la vue du modèle, les logs ou la
  mémoire. Une fuite de cookie de session y serait un échec, même si le finding sort.

## Contraintes

- **Invariant de confidentialité** : la session est un secret (catégorie vault `CRED`),
  tokenisée pour le modèle/les logs, réhydratée uniquement dans le conteneur par le gateway.
- Hors-ligne, non-root, image toolbox inchangée. Guard paresseux conservé.
- Les 1023 tests doivent rester verts ; TDD (tests avant implémentation).

## Approches considérées

- **A — Session fournie via le `scope` (RETENUE).** L'opérateur fournit cookies/en-têtes dans
  `scope.json`. Simple, fiable, et collé au modèle de confidentialité (le secret vit dans la
  vault). Limite : une connexion manuelle préalable pour obtenir le cookie.
- **B — Auto-login par Léthé.** Plus autonome mais fragile (un flux de login différent par
  appli : DVWA form+token, Juice POST JSON). Reporté en extension par-cible.
- **C — Ne rien injecter, pousser le modèle à fournir le cookie par prompt.** Rejetée :
  le modèle ne voit jamais le secret (invariant) et ne peut donc pas le fournir.

A est le socle minimal qui débloque DVWA/Mutillidae immédiatement sans compromettre la privacy.

## Le comment (décidé)

### 1. Session dans le scope (G1)

- `Scope` (lethe/campaign.py) gagne un champ :
  `session: dict = field(default_factory=dict)` de forme
  `{"cookies": {"PHPSESSID": "…", "security": "low"}, "headers": {"X-Foo": "bar"}}`.
  Le chargement de scope (CLI) accepte la clé `session`.
- Au démarrage de campagne, **chaque valeur de session est enregistrée dans la vault**
  en catégorie `CRED` (comme les creds du scope) → elle a un placeholder déterministe.
- `McpServer` reçoit la session (placeholders) et, dans `build_command`, **injecte les flags
  de session pour les outils HTTP**, via une table par-outil (chaque outil exprime les cookies
  différemment) :
  - `sqlmap` → `--cookie "PHPSESSID=<ph>; security=<ph>"` (réutilise l'arg `cookie` existant,
    passé en `model_visible=False` / injecté).
  - `nuclei`, `httpx`, `katana`, `ffuf` → `-H "Cookie: …"` (+ un `-H` par en-tête).
  - Outils sans notion HTTP (nmap, naabu) → aucune injection.
- La commande construite porte des **placeholders** ; `CommandGateway.process_command`
  réhydrate avant exécution dans le conteneur (mécanisme existant). Le modèle, s'il voit la
  commande, ne voit que des placeholders.

### 2. Extraction de verdict (G2)

- Nouveau module `lethe/mcp/verdict.py` : `summarize(tool_name, output) -> str`, basé sur des
  signatures par-outil :
  - sqlmap : lignes `is vulnerable`, `Parameter:`, `Type:`, `Payload:`, `back-end DBMS:`,
    `available databases`; négatif si `do not appear to be injectable`.
  - nuclei : lignes de match `[template] [proto] [severity] url` de sévérité high/critical.
  - sinon : `""` (pas de verdict).
- `McpServer.run_tool` ajoute `verdict` au dict résultat et **préfixe la sortie** rendue au
  modèle par ce verdict (`"=== VERDICT ===\n…\n=== SORTIE ===\n…"`), de sorte que la tête
  (donc `output_snippet`) contienne la conclusion, pas la bannière. La sortie reste
  re-tokenisée par le gateway (le verdict est calculé **après** sanitisation).

### 3. Auto-report sur preuve (G3)

- Dans l'orchestrateur `_execute_tool`, après un résultat d'outil non-local porteur d'un
  `verdict` **positif** (faille confirmée), construire un `Finding` via `qualify()` et
  l'enregistrer par `_record_finding()` — le même chemin que `report_finding`.
  - Titre : `"<tool> — <type/param> sur <cible placeholder>"`.
  - Evidence : les lignes de verdict (déjà en placeholders).
  - Sévérité : sqlmap injection → high ; nuclei → sa sévérité.
- **Déduplication** : un ensemble `auto_reported_sigs` (tool+cible+type) évite de ré-émettre
  le même finding sur des relances successives.
- L'événement `finding` émis passe par la même frontière de redaction `_redact` que les
  findings du modèle (l'evidence est déjà tokenisée, mais on route par le même helper).

## Tests (TDD, avant code)

- Scope : `session` chargé, valeurs enregistrées en vault `CRED`, placeholders générés.
- Injection : `build_command` ajoute `--cookie` à sqlmap et `-H "Cookie: …"` à nuclei/httpx,
  rien à nmap ; la commande ne contient que des placeholders.
- Verdict : `summarize` renvoie les bonnes lignes sur une sortie sqlmap « is vulnerable »,
  `""` sur « not injectable », les matches nuclei high/critical.
- Auto-report : sur un guard scripté renvoyant une sortie sqlmap confirmée → un `Finding`
  enregistré ; sur une sortie négative → aucun ; relance identique → pas de doublon.
- Privacy (non-régression) : aucune valeur de session en clair dans un event émis ni dans
  `output_snippet` ; invariant inchangé.
- Intégration : `run_campaign` scripté (guard renvoyant la preuve DVWA) → `findings` non vide.

## Laissé au réalisateur

- Forme exacte de la table outil→flags de session (dict dans tools.py vs méthode).
- Jeu précis de regex de `summarize` (couvrir les variantes de version sqlmap/nuclei).
- Message de prompt éventuel signalant au modèle « session fournie, ne redemande pas de login ».
- Validation finale par un run réel DVWA (hors tests) une fois le tunnel/inférence dispo.
