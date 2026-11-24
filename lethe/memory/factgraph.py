# SPDX-License-Identifier: Apache-2.0
"""FactGraph : mémoire de travail typée du modèle (hôtes, services, creds, vulns, loot, flags).

Le modèle émet des facts en forme placeholder via le canal findings JSON ; ``FactGraph.add`` les
garde (taille bornée, puis ``verify_fact_text``) avant stockage, et ``render`` en produit une vue
compacte et bornée à injecter dans le prompt.

Doctrine de dégradation : un fact qui échoue la garde est ABANDONNÉ et remplacé par une note
générique ; ``add`` ne lève jamais et ne stoppe jamais la campagne. Les notes de rejet portent un
message FIXE : ni la valeur refusée, ni les raisons de ``verify_fact_text`` (qui citent des
fragments de valeur) ne sont jamais persistées, sinon la garde fuiterait elle-même.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from lethe.gateway.vault import PrivacyVault
from lethe.memory.verify import verify_fact_text
from lethe.model.context import estimate_tokens

FACT_KINDS = {"host", "service", "cred", "vuln", "loot", "flag", "note"}

# Ordre de rendu (déroulé naturel d'une campagne) ; contient exactement FACT_KINDS.
_RENDER_ORDER = ("host", "service", "cred", "vuln", "loot", "flag", "note")

# Plafond du texte cumulé d'un fact (clés + valeurs + description + source). Le scan « collé » de
# verify_fact_text coûte ~n * 58 HMAC (mesuré : ~0,12 s pour 1000 caractères, ~2 s pour 20k) :
# sans plafond, un fact démesuré est un vecteur de CPU. 1000 dépasse largement un fact légitime
# (et le rendu coupe chaque ligne à _MAX_LINE_CHARS).
# Au-delà du plafond le fact est REJETÉ (et non tronqué-puis-stocké) : tronquer uniquement la copie
# envoyée au garde laisserait stocker, non vérifiée, la valeur placée après la coupe.
MAX_FACT_TEXT_CHARS = 1000

# Messages FIXES des notes de rejet : jamais construits à partir du brouillon ni du garde.
REJECT_LEAK_MSG = "fact rejeté : fuite potentielle détectée"
REJECT_OVERSIZE_MSG = "fact rejeté : taille excessive"
REJECT_EMPTY_MSG = "fact rejeté : brouillon vide ou malformé"

# Longueur maximale d'une ligne dans le rendu (un fact accepté peut peser MAX_FACT_TEXT_CHARS).
_MAX_LINE_CHARS = 300
_TRUNCATION_MARK = "[... tronqué]"


@dataclass
class Fact:
    """Un fait de la mémoire de travail ; toutes les valeurs sont en forme placeholder."""

    id: str
    kind: str
    data: dict[str, str]
    description: str = ""
    source: str | None = None


@dataclass
class _Draft:
    """Brouillon normalisé (types sûrs) issu d'une sortie de modèle potentiellement malformée."""

    kind: str
    data: dict[str, str] = field(default_factory=dict)
    description: str = ""
    source: str | None = None

    def text_len(self) -> int:
        return (
            sum(len(k) + len(v) for k, v in self.data.items())
            + len(self.description)
            + len(self.source or "")
        )

    def guard_text(self) -> str:
        """Tout ce qui finira stocké/rendu : clés, valeurs, description et source."""
        parts = [*self.data.keys(), *self.data.values(), self.description, self.source or ""]
        return " ".join(parts)


def _as_text(value: object) -> str:
    if isinstance(value, str):
        return value
    return "" if value is None else str(value)


def _normalize(fact_draft: object) -> _Draft:
    """Coerce défensivement un brouillon quelconque : kind inconnu -> note, data non-dict -> {}."""
    draft = fact_draft if isinstance(fact_draft, dict) else {}
    kind = draft.get("kind")
    if not isinstance(kind, str) or kind not in FACT_KINDS:
        kind = "note"
    raw_data = draft.get("data")
    data: dict[str, str] = {}
    if isinstance(raw_data, dict):
        data = {_as_text(k): _as_text(v) for k, v in raw_data.items()}
    raw_source = draft.get("source")
    source = _as_text(raw_source) if raw_source is not None else None
    return _Draft(kind, data, _as_text(draft.get("description")), source or None)


class FactGraph:
    """Mémoire de travail typée, en RAM, purgée à la fin de la campagne."""

    def __init__(self) -> None:
        self._facts: list[Fact] = []
        self._counters: dict[str, int] = {}

    def _store(
        self,
        kind: str,
        data: dict[str, str],
        description: str = "",
        source: str | None = None,
    ) -> Fact:
        n = self._counters.get(kind, 0) + 1
        self._counters[kind] = n
        fact = Fact(f"{kind}-{n:03d}", kind, data, description, source)
        self._facts.append(fact)
        return fact

    def _reject(self, message: str) -> Fact:
        """Note de rejet : message fixe uniquement, jamais de donnée issue du brouillon."""
        return self._store("note", {}, message)

    def add(self, fact_draft: dict, vault: PrivacyVault) -> Fact:
        """Garde puis stocke un fact ; si la garde échoue, stocke et retourne une note de rejet.

        Ne lève jamais. Ordre : normalisation défensive, plafond de taille (avant tout scan
        coûteux), puis ``verify_fact_text`` sur clés + valeurs + description + source. Un texte
        impossible à vérifier (exception du garde, surrogate isolée non encodable en UTF-8) est
        traité comme une fuite potentielle : la garde échoue fermée.
        """
        try:
            draft = _normalize(fact_draft)
        except Exception:  # noqa: BLE001 - dégradation : un brouillon pathologique ne plante rien
            return self._reject(REJECT_EMPTY_MSG)

        if not draft.data and not draft.description:
            return self._reject(REJECT_EMPTY_MSG)
        if draft.text_len() > MAX_FACT_TEXT_CHARS:
            return self._reject(REJECT_OVERSIZE_MSG)

        try:
            text = draft.guard_text()
            text.encode("utf-8")  # une surrogate isolée planterait aussi le prompt en aval
            reasons = verify_fact_text(text, vault)
        except Exception:  # noqa: BLE001 - fail closed
            return self._reject(REJECT_LEAK_MSG)
        if reasons:
            # Les raisons citent des fragments de la valeur : on ne les stocke jamais.
            return self._reject(REJECT_LEAK_MSG)

        return self._store(draft.kind, draft.data, draft.description, draft.source)

    def facts(self, kind: str | None = None) -> list[Fact]:
        """Facts stockés (copie), dans l'ordre d'insertion ; filtrés par ``kind`` si fourni."""
        if kind is None:
            return list(self._facts)
        return [f for f in self._facts if f.kind == kind]

    def render(self, max_per_kind: int = 8, max_tokens: int = 1500) -> str:
        """Vue compacte groupée par kind : au plus ``max_per_kind`` facts récents par kind.

        La sortie tient en ``max_tokens`` (au sens de ``estimate_tokens``) ; au-delà, les lignes
        les plus tardives sont retirées au profit d'un marqueur de troncature.
        """
        if max_tokens <= 0:
            return ""
        lines: list[str] = []
        for kind in _RENDER_ORDER:
            group = self.facts(kind)
            if not group:
                continue
            shown = group[-max_per_kind:] if max_per_kind > 0 else []
            hidden = len(group) - len(shown)
            lines.append(f"[{kind}]" + (f" (+{hidden} plus anciens)" if hidden else ""))
            lines.extend(_format_fact(f) for f in shown)

        def fits(text: str) -> bool:
            return estimate_tokens(text) <= max_tokens

        full = "\n".join(lines)
        if fits(full):
            return full

        kept: list[str] = []
        for line in lines:
            if not fits("\n".join([*kept, line, _TRUNCATION_MARK])):
                break
            kept.append(line)
        out = "\n".join([*kept, _TRUNCATION_MARK])
        while out and not fits(out):  # budget plus petit que le marqueur lui-même
            out = out[:-1]
        return out

    def clear(self) -> None:
        """Vide le graphe et remet les compteurs d'id à zéro."""
        self._facts.clear()
        self._counters.clear()


def _format_fact(fact: Fact) -> str:
    """Une ligne par fact, sans saut de ligne ni espace multiple (le texte vient du modèle)."""
    parts = [f"- {fact.id}"]
    if fact.data:
        parts.append(" ".join(f"{k}={v}" for k, v in fact.data.items()))
    if fact.description:
        parts.append(f"— {fact.description}")
    if fact.source:
        parts.append(f"[{fact.source}]")
    line = " ".join(" ".join(parts).split())
    if len(line) > _MAX_LINE_CHARS:
        line = line[: _MAX_LINE_CHARS - 1] + "…"
    return line
