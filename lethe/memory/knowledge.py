# SPDX-License-Identifier: AGPL-3.0-or-later
"""KnowledgeBase : bibliothèque de techniques générique, hors-ligne, interrogée par mot-clé.

Référentiel clean-room au niveau OWASP/HackTricks : CE QU'est une classe de faiblesse, COMMENT la
reconnaître, et QUELS outils standard s'appliquent — jamais de payload armé ni de donnée client.
Les entrées vivent dans ``<repo>/kb/entries/*.json`` (une par fichier), lues et scorées en stdlib
seul (``json``, ``re``, ``pathlib``) : aucune dépendance externe, aucun accès réseau.

Garde de confidentialité : tout le corpus est générique et passe ``detect`` sans rien déclencher
(placeholders neutres ``TARGET``/``<host>`` uniquement, jamais d'hôte, d'IP, de domaine ou d'URL).

Recherche : recouvrement de tokens requête ↔ (titre compté deux fois + description + detail + tags).
Requête vide/blanche → ``[]``. ``get`` charge une entrée par id ; ``list_entries`` lit toutes les
entrées valides en ignorant (avec un avertissement) les fichiers malformés plutôt que de planter.
"""

from __future__ import annotations

import json
import re
import warnings
from pathlib import Path

# Champs renvoyés par search (vue brève, sans le detail ni les commandes complètes).
_BRIEF_FIELDS = ("id", "title", "description", "tags", "source")

_TOKEN_RE = re.compile(r"[a-z0-9]+")
# Le titre pèse plus : ses tokens sont comptés deux fois dans l'index de scoring.
_TITLE_WEIGHT = 2


def _tokens(text: str) -> list[str]:
    """Tokens alphanumériques minuscules de ``text`` (tokeniseur de recherche, pas de garde)."""
    return _TOKEN_RE.findall(text.lower())


class KnowledgeBase:
    """Référentiel hors-ligne de techniques, interrogé par mot-clé (``root/entries/*.json``)."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    @classmethod
    def default_root(cls) -> Path:
        """Le dossier ``kb/`` à la racine du dépôt (``<repo>/kb``)."""
        return Path(__file__).resolve().parents[2] / "kb"

    @property
    def _entries_dir(self) -> Path:
        return self.root / "entries"

    def list_entries(self) -> list[dict]:
        """Toutes les entrées valides, triées par id ; un fichier malformé est ignoré (warning)."""
        entries: list[dict] = []
        for path in sorted(self._entries_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                warnings.warn(f"KnowledgeBase: entrée illisible ignorée {path.name}: {exc}")
                continue
            if not isinstance(data, dict) or "id" not in data:
                warnings.warn(f"KnowledgeBase: entrée malformée ignorée {path.name}")
                continue
            entries.append(data)
        return entries

    def get(self, entry_id: str) -> dict:
        """Charge l'entrée d'id ``entry_id`` ; ``KeyError`` si elle n'existe pas."""
        for entry in self.list_entries():
            if entry.get("id") == entry_id:
                return entry
        raise KeyError(entry_id)

    @staticmethod
    def _index_tokens(entry: dict) -> list[str]:
        """Tokens scorés d'une entrée : titre pondéré x2, puis description, detail et tags."""
        title = str(entry.get("title", ""))
        parts = [str(entry.get("description", "")), str(entry.get("detail", ""))]
        parts.extend(str(tag) for tag in entry.get("tags", []) or [])
        return _tokens(title) * _TITLE_WEIGHT + _tokens(" ".join(parts))

    @staticmethod
    def _brief(entry: dict) -> dict:
        """Vue brève d'une entrée (sans le detail long ni les commandes)."""
        return {field: entry.get(field) for field in _BRIEF_FIELDS}

    def search(self, query: str, tag: str | None = None, limit: int = 5) -> list[dict]:
        """Entrées (vue brève) dont les tokens recouvrent ``query``, triées par score décroissant.

        Score = nombre de tokens de la requête présents dans l'index de l'entrée (titre compté
        deux fois). Filtre optionnel ``tag`` (insensible à la casse). Requête vide/blanche → ``[]``.
        """
        wanted = set(_tokens(query))
        if not wanted:
            return []
        tag_lower = tag.lower() if tag else None
        scored: list[tuple[int, str, dict]] = []
        for entry in self.list_entries():
            tags_lower = {str(t).lower() for t in entry.get("tags", []) or []}
            if tag_lower is not None and tag_lower not in tags_lower:
                continue
            index = self._index_tokens(entry)
            score = sum(index.count(token) for token in wanted)
            if score > 0:
                scored.append((score, str(entry.get("id", "")), entry))
        # Tri par score décroissant, puis id croissant pour un ordre stable.
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [self._brief(entry) for _score, _id, entry in scored[:limit]]
