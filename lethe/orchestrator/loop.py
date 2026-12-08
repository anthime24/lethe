# SPDX-License-Identifier: AGPL-3.0-or-later
"""Boucle d'orchestration : le modèle choisit les outils, l'orchestrateur exécute."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from lethe.gateway.tokenizer import detect
from lethe.gateway.vault import PrivacyVault
from lethe.memory.factgraph import FactGraph
from lethe.model.context import GRAPH_RENDER_MAX_TOKENS, LOOP_OUTPUT_CHARS, LOOP_TAIL
from lethe.observability.events import Event
from lethe.observability.observer import NullObserver, Observer
from lethe.orchestrator.qualifier import Finding, qualify
from lethe.orchestrator.roles import Role, load_role

# Titre du message qui porte le rendu du FactGraph (mémoire de travail structurée).
GRAPH_HEADER = "## Mémoire de travail (faits)\n"


def _coalesce_same_role(messages: list[dict]) -> list[dict]:
    """Fusionne les messages ADJACENTS de même rôle en un seul (contenus joints par ``\\n\\n``).

    La construction du prompt empile par commodité plusieurs blocs ``user`` d'affilée
    (résumé d'état + rendu du graphe, puis le dernier output d'outil suivi du contrat).
    Les templates permissifs (qwen) tolèrent ces répétitions, mais un template à
    alternance stricte (ex. Foundation-Sec) renvoie un 400 Bad Request. On garantit donc
    l'alternance des rôles en sortie, sans rien perdre : l'ordre et le texte sont préservés,
    seules les frontières de messages changent.
    """
    merged: list[dict] = []
    for msg in messages:
        if merged and merged[-1]["role"] == msg["role"]:
            merged[-1] = {
                "role": msg["role"],
                "content": f"{merged[-1]['content']}\n\n{msg['content']}",
            }
        else:
            merged.append(dict(msg))
    return merged

# Contrat d'usage des outils, ré-ajouté en DERNIER message à chaque tour : quand la fenêtre glisse
# et évince le début du prompt, ces règles survivent. Reste compact (budget : marge graphe/KB du
# préflight, cf. lethe.model.context.GRAPH_KB_MARGIN_TOKENS).
TOOL_USE_CONTRACT = (
    "Continue. Rules (valid every turn):\n"
    "- To act, call a tool through the tool-calling interface; never write a command as text.\n"
    "- Targets are OPAQUE TOKENS (e.g. URL_001, HOST_INTERNAL_002). Pass the EXACT token from "
    "Scope/Target as the tool's target argument. NEVER invent or guess a real hostname, domain, "
    "URL or IP (no 'example.com'): the system substitutes the real value at execution time.\n"
    "- To report a finding, call the report_finding tool (title, evidence).\n"
    "- To record a fact, call the record_fact tool (kind in "
    "host|service|cred|vuln|loot|flag|note, data as key/value with placeholders only).\n"
    "- When the phase is finished say PHASE_COMPLETE; to abort say STOP."
)

# Reporting-as-a-tool : findings/facts émis par le canal de tool-calling (comme les autres outils),
# plus seulement en contenu texte. Un modèle agentique pilote les outils par ce canal ; un appel
# structuré court-circuite le contenu de la réponse (cf. run_phase), donc sans ces outils aucun
# finding ne pouvait être émis. Le parse du contenu JSON reste en secours pour les modèles sans
# function-calling natif. Ces deux outils sont traités dans l'orchestrateur (``_execute_tool``),
# jamais envoyés à la toolbox MCP.
REPORT_FINDING_TOOL = "report_finding"
RECORD_FACT_TOOL = "record_fact"
REPORTING_TOOL_SCHEMAS: list[dict] = [
    {
        "name": REPORT_FINDING_TOOL,
        "description": "Report a validated finding. Call this once you have evidence of a vulnerability.",
        "parameters": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Short finding title"},
                "evidence": {
                    "type": "string",
                    "description": "Proof: request/response, differential, or extracted data (placeholders only)",
                },
            },
            "required": ["title", "evidence"],
        },
    },
    {
        "name": RECORD_FACT_TOOL,
        "description": "Record a fact into working memory (host, service, credential, vuln, loot, flag or note).",
        "parameters": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "description": "host|service|cred|vuln|loot|flag|note"},
                "data": {"type": "object", "description": "Key/value details, placeholders only"},
            },
            "required": ["kind", "data"],
        },
    },
]

# G2 gating de phase : outils de découverte de contenu. Tant qu'aucun n'a été exécuté, la phase ne
# peut pas se conclure (STOP / PHASE_COMPLETE sont refusés avec une correction).
CONTENT_DISCOVERY_TOOLS = {"feroxbuster", "ffuf", "katana"}
CONTENT_DISCOVERY_GATING_CORRECTION = (
    "Tu ne peux pas conclure la phase : aucune découverte de contenu n'a encore été exécutée. "
    "Lance d'abord un outil de découverte de contenu (par exemple feroxbuster) sur le token de "
    "cible du scope, puis exploite ses résultats avant de conclure."
)

# Phase d'exploitation : outils qui comptent comme une tentative d'exploitation. Tant qu'aucun n'a
# tourné, la phase exploit ne peut pas se conclure (le gating de clôture, par phase, ci-dessous).
EXPLOITATION_TOOLS = {"sqlmap", "nuclei"}
EXPLOITATION_GATING_CORRECTION = (
    "Tu ne peux pas conclure la phase d'exploitation : aucun outil d'exploitation n'a encore été "
    "lancé. Attaque les endpoints découverts (sqlmap sur un paramètre injectable, ou nuclei sur la "
    "cible), confirme la faille, puis appelle report_finding avant de conclure."
)

# Gating de clôture PAR PHASE : (ensemble d'outils requis, correction si clôture prématurée). Une
# phase absente de ce mapping n'est pas gardée. ``current_phase`` porte le nom de PHASE (recon,
# exploit), pas le nom de rôle.
PHASE_GATES: dict[str, tuple[frozenset[str], str]] = {
    "recon": (frozenset(CONTENT_DISCOVERY_TOOLS), CONTENT_DISCOVERY_GATING_CORRECTION),
    "exploit": (frozenset(EXPLOITATION_TOOLS), EXPLOITATION_GATING_CORRECTION),
}

# Séquence des rôles joués par une campagne : reconnaissance (rôle web) puis exploitation.
CAMPAIGN_PHASES = ("web", "exploit")

# Correction injectée quand le modèle renvoie un contenu non parsable (ni appel d'outil, ni fact,
# ni finding, ni STOP/PHASE_COMPLETE). Ce contenu ne TERMINE PAS la phase : on redirige et on
# continue (borné par max_iterations), pour ne pas laisser un format d'appel légèrement différent
# s'échapper de la boucle (cf. qwen3-coder qui sortait en `unparsed_content`).
UNPARSED_CONTENT_CORRECTION = (
    "Je n'ai pas pu interpréter ta réponse. Appelle un outil via l'interface d'appel d'outils "
    "(ou report_finding / record_fact), ou écris STOP ou PHASE_COMPLETE pour terminer la phase."
)

# G3 anti-note-spam : nombre maximal de facts acceptés d'affilée (sans exécution d'outil ni finding
# entre eux). Au-delà, les facts sont refusés et le modèle est redirigé vers l'action.
MAX_CONSECUTIVE_FACTS = 3
NOTE_SPAM_CORRECTION = (
    "Tu as enregistré trop de faits d'affilée sans agir : ces faits ne sont plus ajoutés à la "
    "mémoire de travail. Appelle maintenant un outil via l'interface d'appel d'outils, puis "
    "enregistre les résultats une fois l'outil exécuté."
)

# Signaux de fin de phase (bornés au mot : ``STOPPED`` n'est pas un STOP). Ils ne servent qu'à
# nommer la raison dans ``phase_end`` : ils ne décident pas de la terminaison.
_STOP_RE = re.compile(r"\bSTOP\b")
_PHASE_COMPLETE_RE = re.compile(r"\bPHASE_COMPLETE\b")
# Blocs de raisonnement des modèles « reasoning » (ex. Foundation-Sec) : <think>...</think>.
# Ollama ne les filtre pas ; on les retire avant parsing (sinon ils cassent le parse
# finding/fact/outil et polluent le snippet d'observabilité).
_THINK_CLOSED_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_THINK_OPEN_RE = re.compile(r"<think>.*$", re.DOTALL | re.IGNORECASE)


def _strip_reasoning(text: str) -> str:
    """Retire les blocs <think>...</think> (fermés puis non fermés) et rend le reste nettoyé."""
    out = _THINK_CLOSED_RE.sub("", text)
    out = _THINK_OPEN_RE.sub("", out)
    return out.strip()


_THINK_EXTRACT_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)
_THINK_OPEN_EXTRACT_RE = re.compile(r"<think>(.*)$", re.DOTALL | re.IGNORECASE)


def _extract_reasoning(text: str) -> str:
    """Inverse de ``_strip_reasoning`` : renvoie le texte des blocs <think> (fermés + tail non fermé),
    sans les balises, concaténé ; "" s'il n'y en a pas. Sert à capter le raisonnement d'un modèle
    qui l'émet dans le contenu plutôt que dans un champ dédié."""
    parts = [m for m in _THINK_EXTRACT_RE.findall(text)]
    tail = _THINK_OPEN_EXTRACT_RE.search(_THINK_EXTRACT_RE.sub("", text))
    if tail:
        parts.append(tail.group(1))
    return "\n".join(p.strip() for p in parts if p.strip()).strip()


def _extract_json_object(text: str) -> dict | None:
    """Premier objet JSON d'un texte, même entouré de prose, ou None.

    Parseur tolérant partagé par _parse_finding / _parse_fact : essaie le texte entier, puis, à
    défaut, le premier bloc ``{...}`` équilibré trouvé. Ferme l'échappatoire `unparsed_content` pour
    les modèles qui noient leur JSON dans du texte."""
    s = (text or "").strip()
    if not s:
        return None
    try:
        obj = json.loads(s)
    except (json.JSONDecodeError, ValueError):
        m = re.search(r"\{.*\}", s, re.DOTALL)
        if not m:
            return None
        try:
            obj = json.loads(m.group(0))
        except (json.JSONDecodeError, ValueError):
            return None
    return obj if isinstance(obj, dict) else None

# Longueur maximale (caractères) des extraits de sortie/contenu portés par les événements.
_EVENT_SNIPPET_CHARS = 200

# Marqueur substitué à toute valeur sensible détectée dans un événement. ASCII pur : un caractère
# hors Latin-1/cp1252 ferait échouer l'affichage sur un terminal non UTF-8.
_REDACTED = "[redacted]"


def _redact(value: Any) -> Any:
    """Copie de ``value`` où toute valeur que ``detect()`` repère est remplacée par ``_REDACTED``.

    Frontière de confidentialité des événements : le modèle ne détient que des placeholders, mais
    ce qu'il écrit (arguments d'outil, titre de finding, contenu non parsé) est émis tel quel et un
    modèle qui hallucine ou subit une injection peut y glisser un littéral. Les placeholders
    (``URL_001``) ne sont pas des détections et passent intacts. ``str`` -> masquée ; ``dict``
    (clés ``str`` comprises, elles aussi écrites par le modèle) / ``list`` / ``tuple`` -> récursif
    (un tuple devient une liste, JSON-plain) ; le reste (int/bool/None) est rendu tel quel.

    Fermeture par défaut : le résultat d'une chaîne est TOUJOURS ``detect()``-propre. Si, une fois
    les spans masqués, ``detect()`` signale encore quelque chose (ex. ``mongodb://u:p@10.0.0.5/db``
    donne ``mongodb://[redacted]:[redacted]@[redacted]``, forme d'URL à identité encore détectée,
    ou un chevauchement partiel de spans), la chaîne entière devient le seul marqueur.
    """
    if isinstance(value, str):
        out: list[str] = []
        pos = 0
        for det in sorted(detect(value), key=lambda d: (d.start, d.end)):
            if det.start < pos:  # chevauchement : déjà masqué
                continue
            out.append(value[pos:det.start])
            out.append(_REDACTED)
            pos = det.end
        if not out:
            return value
        out.append(value[pos:])
        redacted = "".join(out)
        return redacted if not detect(redacted) else _REDACTED
    if isinstance(value, dict):
        return {_redact(k): _redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    return value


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
    # Canal de correction : messages correctifs (textes statiques) poussés par les gardes de
    # discipline, injectés dans le prochain prompt puis vidés par run_phase.
    corrections: list[str] = field(default_factory=list)
    # Signatures (nom + args canoniques) des appels d'outils déjà exécutés : G1 anti-doublon.
    executed_tool_sigs: set[str] = field(default_factory=set)
    # Gating de clôture (par phase) : passe à True dès qu'un outil du gate de la PHASE courante
    # (PHASE_GATES[current_phase]) a réellement été exécuté (quel que soit son exit_code) ; tant
    # qu'il est False, la clôture de phase est refusée. Remis à False au début de chaque phase.
    gate_satisfied: bool = False
    # G3 : nombre de facts émis d'affilée sans exécution d'outil ni finding entre eux. Remis à 0 par
    # une exécution d'outil réelle (``_execute_tool``) et par un finding ; au-delà de
    # ``MAX_CONSECUTIVE_FACTS``, les facts sont refusés.
    consecutive_facts: int = 0
    # Auto-report (Mur C) : signatures (outil + cible + preuve) des findings déjà émis
    # automatiquement sur verdict confirmé, pour ne pas les ré-émettre. PERSISTE entre phases
    # (comme les findings), donc jamais réinitialisé par _reset_phase_state.
    auto_reported_sigs: set[str] = field(default_factory=set)


class Orchestrator:
    """Boucle modèle <-> MCP."""

    def __init__(
        self,
        model: object,
        mcp: object,
        state: CampaignState,
        vault: PrivacyVault | None = None,
        context_budget: int = 24000,
        observer: Observer | None = None,
    ) -> None:
        self._model = model
        self._mcp = mcp
        self.state = state
        self._context_budget = context_budget
        self._observer: Observer = observer or NullObserver()
        # Garde anti-fuite des facts : sans vault fourni, un vault vide garde detect() et le scan
        # d'IP littérales (mais ne connaît aucune valeur enregistrée) au lieu de rejeter tout fact.
        self._vault = vault if vault is not None else PrivacyVault("orchestrator")
        self.graph = FactGraph()

    def _emit(self, kind: str, **data: object) -> None:
        """Émet un événement daté de la phase/itération courantes.

        ``data`` doit rester JSON-plain (str/int/bool/list/dict) : le sink JSONL sérialise sans
        ``default=str``. ``kind`` est réservé au type d'événement (le type d'un fact se range sous
        ``fact_kind``).

        Toutes les valeurs passent par ``_redact`` avant l'émission : un événement est detect()-propre
        par construction, y compris face à un modèle qui écrit un littéral. Seul l'événement est
        expurgé ; l'état de la campagne et les appels MCP gardent les valeurs d'origine.
        """
        self._observer.emit(
            Event.now(kind, self.state.current_phase, self.state.iteration, **_redact(data))
        )

    def _build_messages(self, role: Role) -> list[dict]:
        system = role.full_prompt
        if self.state.lessons:
            system += "\n\n## Leçons de campagnes précédentes\n"
            for lesson in self.state.lessons:
                system += f"- {json.dumps(lesson, ensure_ascii=False)}\n"

        messages: list[dict] = [{"role": "system", "content": system}]

        state_summary = (
            f"Phase: {self.state.current_phase}\n"
            f"Scope (opaque target tokens — use verbatim as tool targets): {', '.join(self.state.scope)}\n"
            f"Target: {self.state.target_description}\n"
            f"Findings so far: {len(self.state.findings)}\n"
        )
        messages.append({"role": "user", "content": state_summary})

        # Rendu borné du graphe de faits ; rien n'est injecté tant que le graphe est vide.
        graph_view = self.graph.render(max_tokens=GRAPH_RENDER_MAX_TOKENS)
        if graph_view:
            messages.append({"role": "user", "content": GRAPH_HEADER + graph_view})

        tail = self.state.tool_history[-LOOP_TAIL:]
        for entry in tail:
            messages.append({"role": "assistant", "content": json.dumps(entry.get("call", {}))})
            messages.append({"role": "user", "content": entry.get("output", "")[:LOOP_OUTPUT_CHARS]})

        # Corrections en attente (lecture seule : c'est run_phase qui vide la file). Messages user,
        # fusionnés par _coalesce_same_role dans le dernier bloc user ; le contrat reste après.
        for correction in self.state.corrections:
            messages.append({"role": "user", "content": correction})

        # Anti-éviction : le contrat d'usage des outils est toujours le dernier message.
        messages.append({"role": "user", "content": TOOL_USE_CONTRACT})
        # Alternance stricte des rôles : un template strict refuse deux messages user d'affilée.
        return _coalesce_same_role(messages)

    def _parse_finding(self, text: str) -> Finding | None:
        data = _extract_json_object(text)
        if isinstance(data, dict) and "title" in data and "evidence" in data:
            try:
                return qualify(data)
            except (ValueError, KeyError):
                return None
        return None

    def _parse_fact(self, text: str) -> dict | None:
        """Brouillon de fact (``{"kind", "data"}``) émis par le modèle, ou None (parseur tolérant)."""
        data = _extract_json_object(text)
        if isinstance(data, dict) and "kind" in data and "data" in data:
            return data
        return None

    def _parse_text_tool_call(self, text: str) -> tuple[str, dict] | None:
        """Appel d'outil émis en TEXTE par le modèle, ``{"name", "arguments"}``, ou None.

        Beaucoup de modèles locaux (ex. qwen2.5-coder via Ollama) n'émettent pas d'appel
        d'outil structuré (``tool_calls``) mais écrivent le JSON de l'appel dans le contenu.
        On le reconnaît ici pour que la boucle l'exécute au lieu de le prendre pour du
        texte non parsable et de clore la phase. Formes tolérées : objet direct,
        bloc markdown ```` ```json ````, forme imbriquée ``{"function": {...}}`` et
        ``arguments`` fourni comme chaîne JSON.
        """
        s = (text or "").strip()
        if not s:
            return None
        if s.startswith("```"):
            s = re.sub(r"^```[a-zA-Z]*\n?", "", s)
            s = re.sub(r"\n?```$", "", s).strip()
        obj: object = None
        try:
            obj = json.loads(s)
        except (json.JSONDecodeError, ValueError):
            m = re.search(r"\{.*\}", s, re.DOTALL)
            if not m:
                return None
            try:
                obj = json.loads(m.group(0))
            except (json.JSONDecodeError, ValueError):
                return None
        if not isinstance(obj, dict):
            return None
        if isinstance(obj.get("function"), dict):
            obj = obj["function"]
        name = obj.get("name")
        # Le modèle varie la clé des arguments d'un tour à l'autre (arguments/args/parameters/input).
        args = None
        for key in ("arguments", "args", "parameters", "input"):
            if key in obj:
                args = obj[key]
                break
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except (json.JSONDecodeError, ValueError):
                args = {}
        if isinstance(name, str) and name and isinstance(args, dict):
            return (name, args)
        return None

    def _register_finding(self, finding: Finding) -> None:
        """Enregistre un finding, quel que soit son canal (outil ``report_finding`` ou contenu JSON)."""
        self.state.findings.append(finding)
        self.state.consecutive_facts = 0  # G3 : un finding est un progrès, la série de facts repart à zéro
        self._emit(
            "finding",
            title=finding.title,
            status=finding.status.value,
            severity=finding.severity.value,
        )

    def _register_fact(self, draft: dict) -> None:
        """Enregistre un fact (outil ``record_fact`` ou contenu JSON) avec le plafond anti-note-spam (G3).

        ``fact_kind`` et non ``kind`` dans l'événement : ``kind`` est le paramètre d'``Event.now``."""
        self.state.consecutive_facts += 1
        if self.state.consecutive_facts > MAX_CONSECUTIVE_FACTS:
            self.state.corrections.append(NOTE_SPAM_CORRECTION)
            return
        fact = self.graph.add(draft, self._vault)  # garde puis stocke ; ne lève jamais
        self._emit("fact", fact_kind=fact.kind, id=fact.id)

    def _execute_tool(self, tool_name: str, tool_args: dict) -> None:
        """Exécute un appel d'outil et émet les événements, que l'appel soit arrivé
        structuré (``tool_calls``) ou en texte (``_parse_text_tool_call``).

        G1 anti-doublon : un appel de même signature (outil + args canoniques) n'est pas ré-exécuté ;
        il est tracé (``withheld=["duplicate"]``) et une correction redirige le modèle.

        Reporting-as-a-tool : ``report_finding`` / ``record_fact`` sont interceptés ici (avant G1 et
        avant la toolbox) et routés vers l'état de campagne ; ils ne sont jamais exécutés par le MCP."""
        if tool_name == REPORT_FINDING_TOOL:
            self._register_finding(
                qualify({"title": tool_args.get("title", ""), "evidence": tool_args.get("evidence", "")})
            )
            return
        if tool_name == RECORD_FACT_TOOL:
            self._register_fact({"kind": tool_args.get("kind", ""), "data": tool_args.get("data", {})})
            return
        sig = f"{tool_name}:{json.dumps(tool_args, sort_keys=True, ensure_ascii=False)}"
        if sig in self.state.executed_tool_sigs:
            self._emit("tool_call", tool=tool_name, args=tool_args, withheld=["duplicate"])
            self.state.corrections.append(
                "Cet appel d'outil est un doublon : même outil et mêmes arguments déjà exécutés. "
                "Son résultat a déjà été obtenu plus tôt dans la campagne. Ne le relance pas : "
                "exploite ce résultat ou passe à un autre outil ou à d'autres arguments."
            )
            return
        self._emit("tool_call", tool=tool_name, args=tool_args)
        result = self._mcp.run_tool(tool_name, tool_args)
        self.state.executed_tool_sigs.add(sig)
        # Gating par phase : un outil du gate de la phase courante a RÉELLEMENT tourné (chemin
        # d'exécution réelle, après run_tool, quel que soit exit_code) : la porte de clôture s'ouvre.
        gate = PHASE_GATES.get(self.state.current_phase)
        if gate and tool_name in gate[0]:
            self.state.gate_satisfied = True
        # G3 : une exécution réelle est de l'action, elle remet la série de facts à zéro (le skip
        # de doublon, lui, ne passe jamais ici : répéter un appel déjà fait n'est pas agir).
        self.state.consecutive_facts = 0
        self.state.tool_history.append({
            "call": {"name": tool_name, "args": tool_args},
            "output": result.get("output", ""),
        })
        self._emit(
            "tool_result",
            tool=tool_name,
            exit_code=result.get("exit_code"),
            timed_out=bool(result.get("timed_out", False)),
            withheld=list(result.get("withheld") or []),
            output_snippet=(result.get("output") or "")[:_EVENT_SNIPPET_CHARS],
        )
        self._maybe_auto_report(tool_name, tool_args, result)

    def _maybe_auto_report(self, tool_name: str, tool_args: dict, result: dict) -> None:
        """Auto-report (Mur C) : un verdict d'outil confirmé émet un finding directement, sans
        dépendre du modèle. Dédupliqué sur (outil, cible, preuve). L'evidence est déjà re-tokenisée
        par le gateway (placeholders) ; elle passe par ``qualify`` comme tout finding."""
        verdict = result.get("verdict") or {}
        if not verdict.get("confirmed"):
            return
        summary = verdict.get("summary", "")
        target = tool_args.get("url") or tool_args.get("target") or ""
        sig = f"{tool_name}:{target}:{summary}"
        if sig in self.state.auto_reported_sigs:
            return
        self.state.auto_reported_sigs.add(sig)
        self._register_finding(
            qualify({
                "title": f"Faille confirmée par {tool_name} sur {target or 'la cible'}",
                "status": "confirmed",
                "severity": verdict.get("severity") or "medium",
                "evidence": summary,
            })
        )

    def _reset_phase_state(self) -> None:
        """Réinitialise les compteurs/flags PROPRES à une phase, entre deux phases d'une campagne :
        budget d'itérations (--max-iter = par phase), gating (le gate de la phase précédente ne
        compte pas), dédup G1 et série G3. Ce qui PERSISTE : le graphe de faits et les findings
        (la phase exploit lit les découvertes de la recon)."""
        self.state.iteration = 0
        self.state.gate_satisfied = False
        self.state.executed_tool_sigs = set()
        self.state.consecutive_facts = 0

    def run_phase(self, role_name: str) -> list[Finding]:
        role = load_role(role_name)
        self.state.current_phase = role.phase
        findings_start = len(self.state.findings)  # le retour = les findings ajoutés DANS cette phase
        self._emit("phase_start")
        # Raison de sortie par défaut : la boucle s'épuise. Seuls STOP / PHASE_COMPLETE (sous réserve
        # du gating de phase) la remplacent ; un contenu non parsé ne termine jamais une phase.
        reason = "max_iterations"

        while self.state.iteration < self.state.max_iterations:
            self.state.iteration += 1

            messages = self._build_messages(role)
            # Les corrections en attente viennent d'être injectées : on les consomme (une seule fois).
            self.state.corrections.clear()
            tools = self._mcp.list_tools() + REPORTING_TOOL_SCHEMAS
            response = self._model.complete(messages, tools=tools)

            # Capture du raisonnement (deux canaux : champ dédié, ou blocs <think> dans le contenu).
            # Émis AVANT l'action pour que le journal montre « la pensée puis le geste ». Passe par
            # ``_redact`` (texte modèle). Un modèle sans raisonnement n'émet rien.
            reasoning_text = (getattr(response, "reasoning", "") or "").strip()
            if not reasoning_text:
                reasoning_text = _extract_reasoning(getattr(response, "content", "") or "")
            if reasoning_text:
                self._emit("reasoning", text=reasoning_text)

            if hasattr(response, "tool_use") and response.tool_use:
                tool_call = response.tool_use
                tool_name = tool_call.get("name", "") if isinstance(tool_call, dict) else getattr(tool_call, "name", "")
                tool_args = tool_call.get("args", {}) if isinstance(tool_call, dict) else getattr(tool_call, "args", {})
                self._execute_tool(tool_name, tool_args)
                continue

            content = _strip_reasoning(getattr(response, "content", "") or "")

            # Parser D'ABORD : un serveur réel renvoie finish_reason="stop" pour toute réponse
            # texte normale, donc ``stop_reason`` ne dit rien de la fin de phase et n'est jamais lu.
            # Secours : findings/facts émis en contenu texte JSON (modèles sans function-calling natif).
            # Le canal privilégié est l'outil report_finding / record_fact (cf. REPORTING_TOOL_SCHEMAS).
            finding = self._parse_finding(content)
            if finding:
                self._register_finding(finding)
                continue

            draft = self._parse_fact(content)
            if draft is not None:
                self._register_fact(draft)
                continue

            text_call = self._parse_text_tool_call(content)
            if text_call is not None:
                self._execute_tool(text_call[0], text_call[1])
                continue

            # Ni finding ni fact ni appel d'outil (même tolérant) : seuls STOP / PHASE_COMPLETE
            # terminent la phase. Un contenu non parsable n'est PAS un signal de fin : on injecte une
            # correction et on continue (borné par ``max_iterations``), pour fermer l'échappatoire
            # `unparsed_content` par laquelle un format d'appel un peu différent s'évadait.
            if _STOP_RE.search(content):
                reason = "stop"
            elif _PHASE_COMPLETE_RE.search(content):
                reason = "phase_complete"
            else:
                self.state.corrections.append(UNPARSED_CONTENT_CORRECTION)
                continue
            # Gating de clôture PAR PHASE : STOP / PHASE_COMPLETE refusés tant que l'outil de gate de
            # la phase (découverte de contenu en recon, exploitation en exploit) n'a pas tourné.
            gate = PHASE_GATES.get(self.state.current_phase)
            if gate and not self.state.gate_satisfied:
                self.state.corrections.append(gate[1])
                reason = "max_iterations"
                continue
            break

        # La phase n'est pas répétée dans ``data`` : elle est déjà portée par ``Event.phase`` (et
        # ``phase`` est un paramètre d'``Event.now``, comme ``kind``).
        self._emit(
            "phase_end",
            findings=len(self.state.findings),
            facts=len(self.graph.facts()),
            reason=reason,
        )
        return self.state.findings[findings_start:]

    def run_campaign(self) -> list[Finding]:
        all_findings: list[Finding] = []
        for phase in CAMPAIGN_PHASES:
            self._reset_phase_state()  # chaque phase repart avec son budget et son gating
            findings = self.run_phase(phase)
            all_findings.extend(findings)
        return all_findings

    def inject_lessons(self, lessons: list[dict]) -> None:
        self.state.lessons.extend(lessons)
