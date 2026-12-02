# SPDX-License-Identifier: AGPL-3.0-or-later
"""Chargement des rôles et méthodologies depuis des fichiers Markdown."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

_DEFAULT_DIR = Path(__file__).resolve().parent.parent.parent / "methodologies"

_FRONT_RE = re.compile(r"\A---\s*\n(.*?\n)---\s*\n", re.DOTALL)

# Rôle de la campagne v1 : unique source du nom (boucle de campagne ET préflight de contexte).
DEFAULT_ROLE = "web"


@dataclass(frozen=True)
class Role:
    """Un rôle = un prompt système + une méthodologie."""

    name: str
    system_prompt: str
    methodology: str
    phase: str

    @property
    def full_prompt(self) -> str:
        """Prompt système de base (instruction + méthodologie), sans les leçons de campagne.

        Source unique de la composition : la boucle l'utilise pour construire le message système
        et le préflight de contexte pour mesurer ce même message.
        """
        return f"{self.system_prompt}\n\n{self.methodology}"


def load_role(name: str, methodology_dir: Path | None = None) -> Role:
    """Charge un rôle depuis ``methodologies/<name>.md``."""
    d = methodology_dir or _DEFAULT_DIR
    path = d / f"{name}.md"
    text = path.read_text(encoding="utf-8")

    m = _FRONT_RE.match(text)
    if not m:
        raise ValueError(f"{path}: missing YAML frontmatter")

    meta = yaml.safe_load(m.group(1))
    methodology = text[m.end():]

    return Role(
        name=meta.get("name", name),
        system_prompt=meta.get("prompt", ""),
        methodology=methodology,
        phase=meta.get("phase", "recon"),
    )


def list_roles(methodology_dir: Path | None = None) -> list[str]:
    """Liste les rôles disponibles (fichiers .md dans le répertoire)."""
    d = methodology_dir or _DEFAULT_DIR
    return [p.stem for p in d.glob("*.md") if p.is_file()]
