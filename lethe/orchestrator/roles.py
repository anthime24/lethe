# SPDX-License-Identifier: Apache-2.0
"""Chargement des rôles et méthodologies depuis des fichiers Markdown."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

_DEFAULT_DIR = Path(__file__).resolve().parent.parent.parent / "methodologies"


@dataclass(frozen=True)
class Role:
    """Un rôle = un prompt système + une méthodologie."""

    name: str
    system_prompt: str
    methodology: str
    phase: str


def load_role(name: str, methodology_dir: Path | None = None) -> Role:
    """Charge un rôle depuis ``methodologies/<name>.md``.

    Le fichier a un frontmatter YAML (``---`` … ``---``) avec ``name``,
    ``phase`` et ``prompt``, suivis du corps Markdown de la méthodologie.
    """
    # TODO: implémenter
    # 1. Lire methodologies/<name>.md
    # 2. Parser le frontmatter YAML
    # 3. Extraire name, phase, prompt
    # 4. Le reste = methodology
    # 5. Retourner Role
    raise NotImplementedError


def list_roles(methodology_dir: Path | None = None) -> list[str]:
    """Liste les rôles disponibles (fichiers .md dans le répertoire)."""
    d = methodology_dir or _DEFAULT_DIR
    return [p.stem for p in d.glob("*.md") if p.is_file()]
