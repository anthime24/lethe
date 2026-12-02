# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command Gateway : réhydratation sûre au bord d'exécution, re-tokenisation de la sortie, exfiltration.

Le modèle ne voit que des placeholders. Le gateway est le seul endroit où une valeur réelle rentre
dans une commande (``process_command``) et le seul filtre entre la sortie d'un outil et le modèle
(``sanitize_output``). Politique ``DEGRADE`` (défaut) : on ne bloque jamais, un placeholder qui ne
peut pas être restitué sans risque reste tokenisé et la commande s'exécute quand même.

``process_command`` : la commande est découpée par un analyseur shell qui suit les états de citation
(``'``, ``"``, ``\\``, ``$(...)``, ``${...}``, backticks, ``$'...'``, heredocs, commentaires) et
retient pour chaque placeholder son contexte. Un placeholder est réhydraté seulement s'il est à une
position d'argument sûre ; la valeur est alors citée pour son contexte (une valeur n'est jamais deux
arguments, ni une commande). Positions refusées, placeholder laissé tel quel :

* query et fragment d'une URL, port, hôte d'une catégorie qui n'est pas un hôte ;
* un périmètre (``scope``) fait foi, pour toute commande, sans table d'outils : la commande est
  lue en entier à la recherche de jetons d'hôte (placeholder d'hôte, IP sous toute forme, domaine,
  ``PROTO:hôte:port``, ``//hôte/partage``, nom à une étiquette en position d'hôte, hôte construit par
  variable, substitution, accolades ou joker, ou illisible). Si l'un d'eux n'est ni dans ``scope`` ni
  loopback, aucune valeur n'est restituée (identifiants, chemins, tout ce qui n'est pas un hôte), et un
  placeholder d'hôte n'est restitué que s'il est la DESTINATION (partie hôte d'une URL ou d'une
  autorité, cible en position d'hôte) : en donnée il partirait chez l'inconnu. Un hôte que le
  tokeniseur a enregistré en lisant une sortie n'est pas dans le périmètre. Sans ``scope`` : le
  loopback seul. Reconnaissance au mieux et fermée par défaut : le contrôle qui fait autorité est la
  couche structurée des outils MCP (Tâche 5) ;
* un secret (``CRED`` ou tout placeholder devenu secret) dans une commande qui l'imprime
  (``echo``, ``printf``, ``print(...)``), un heredoc, un here-string, un commentaire ;
* le nom de commande (sauf un chemin absolu), un début d'argument qui commencerait par ``-``
  (injection d'option), ``$PH``, ``\\PH``, et dans les chaînes de code (``bash -c``, ``eval``,
  ``python -c``, ``ssh hôte '...'``, ``$(...)``, backticks, heredocs) toute valeur qui a besoin d'être
  citée : on n'y met que des valeurs ``[A-Za-z0-9_@%+=:./-]``.

Tout ce que l'analyseur ne sait pas lire (guillemet ouvert, imbrication trop profonde) fait refuser
toute la commande. ``allow_secret=True`` n'est passé au vault que pour un secret retenu à une position
d'exécution.

``sanitize_output`` : neutralise l'ANSI et les caractères de contrôle, décode les séquences base64
qui contiennent une valeur enregistrée, remplace les valeurs enregistrées secrètes, tokenise
(``tokenizer.tokenize``), puis remplace toute valeur enregistrée restante (hôtes internes,
utilisateurs...), sans casse, sous leurs formes JSON/URL/HTML/base64 et coupées par une fin de ligne.
Un vault expiré ou purgé ne permet pas de savoir quoi masquer : ``RuntimeError`` (fail-closed).
"""

import base64
import html
import ipaddress
import json
import re
import shlex
import socket
import unicodedata
from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import quote, quote_plus

from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE, tokenize
from lethe.gateway.vault import Category, PrivacyVault

__all__ = ["CommandGateway", "GatewayPolicy", "GatewayResult"]


class GatewayPolicy(str, Enum):
    """``DEGRADE`` : un placeholder à risque reste tokenisé et la commande part quand même (défaut).
    ``BLOCK`` : opt-in, la commande est marquée ``blocked`` dès qu'un placeholder doit être retenu."""

    DEGRADE = "degrade"
    BLOCK = "block"


@dataclass
class GatewayResult:
    """Résultat de ``process_command``.

    ``command`` contient des valeurs réelles : pour l'exécution seulement, jamais pour le modèle ni
    les logs (d'où son absence du ``repr``). ``rehydrated``/``withheld`` listent des placeholders,
    ``notes`` des raisons lisibles sans valeur réelle.
    """

    command: str = field(repr=False)
    rehydrated: list[str] = field(default_factory=list)
    withheld: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    blocked: bool = False


# =================================================================================================
# Sortie : ANSI, caractères de contrôle, valeurs enregistrées
# =================================================================================================

_ESCAPES_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI (couleurs, curseur, effacement...)
    r"|\x9b[0-?]*[ -/]*[@-~]"  # CSI 8 bits
    r"|\x1b\][^\x07\x1b]{0,4096}(?:\x07|\x1b\\)?"  # OSC (titre, lien hypertexte) : BEL ou ST
    r"|\x9d[^\x07\x1b\x9c]{0,4096}(?:\x07|\x9c|\x1b\\)?"
    r"|\x1b[PX^_][^\x1b]{0,4096}(?:\x1b\\)?"  # DCS, SOS, PM, APC
    r"|\x1b[ -/]+[0-~]"  # sélection de jeu de caractères
    r"|\x1b[@-Z\\-_0-9=>]"  # séquences à deux octets
)
_OVERSTRIKE_RE = re.compile(r".\x08")  # ``X\bX`` : gras des pages de man
_CONTROL_RE = re.compile(r"[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f-\x9f]")
_FORMFEED_RE = re.compile(r"[\x0b\x0c]")
# Caractères de largeur nulle, soft hyphen, contrôles bidi : ils coupent une valeur sans rien montrer.
_INVISIBLE_RE = re.compile("[­͏᠎​-‏‪-‮⁠-⁤⁦-⁩﻿]")


def _strip_terminal_noise(text: str) -> str:
    """Retire séquences d'échappement, surimpressions, contrôles et caractères invisibles.

    Les valeurs ne sont jamais coupées par une couleur ou un lien hypertexte : la détection voit le
    texte que l'utilisateur lit. Chaque expression est linéaire (quantificateurs bornés)."""
    text = _ESCAPES_RE.sub("", text)
    text = _OVERSTRIKE_RE.sub("", text)
    text = _FORMFEED_RE.sub("\n", text)
    text = _CONTROL_RE.sub("", text)
    return _INVISIBLE_RE.sub("", text)


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_WORD_ONLY_RE = re.compile(r"\w+")
# En dessous de cette longueur, une valeur toute en caractères de mot (``sa``, ``db``) ne se masque
# que comme mot entier : sinon ``usage`` deviendrait ``uUSER_001ge``.
_MIN_SUBSTRING_LEN = 3
_MAX_CHAIN = 32  # suffixes enregistrés examinés par position (borne le coût d'un vault piégé)
_MAX_PLACEHOLDER_DIGITS = 9  # un vault n'émet jamais plus de 10^9 placeholders par catégorie
_LINE_BREAK_RE = re.compile(r"[\r\n]+")
_B64_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{8,}(?:\r?\n[A-Za-z0-9+/_-]{8,})*={0,2}"
)


def _is_word_char(char: str) -> bool:
    return char.isalnum() or char == "_"


# Complétude du masquage de sortie : au mieux, en défense en profondeur. Les formes couvertes sont
# JSON, pourcentage, entités HTML, base64 (valeur seule, ou séquence base64 décodée qui en contient
# une : en-tête Basic ``user:secret``, JWT) et coupure de ligne. Hex, gzip, rot13... sont une queue
# sans fin qu'on ne poursuit pas : la garantie dure est le périmètre (modèle local, scope).
def _variants(value: str) -> set[str]:
    """La valeur et ses formes d'écriture courantes dans une sortie."""
    raw = value.encode("utf-8", "surrogatepass")
    std = base64.b64encode(raw).decode("ascii")
    url = base64.urlsafe_b64encode(raw).decode("ascii")
    escaped = html.escape(value, quote=True)
    forms = {
        value,
        json.dumps(value, ensure_ascii=False)[1:-1],
        json.dumps(value)[1:-1],
        quote(value, safe=""),
        quote(value),
        quote_plus(value, safe=""),
        quote_plus(value),
        html.escape(value, quote=False),
        escaped,
        escaped.replace("&#x27;", "&#39;"),
        std,
        std.rstrip("="),
        url,
        url.rstrip("="),
    }
    return {form for form in forms if form}


class _Scrubber:
    """Aho-Corasick insensible à la casse ASCII : remplace chaque valeur par son placeholder.

    Coût linéaire en la taille du texte, quel que soit le nombre de valeurs. Le plus long match le
    plus à gauche gagne ; deux matchs qui se chevauchent sans que l'un contienne l'autre sont fondus
    en un seul intervalle remplacé par leurs deux placeholders (aucune queue de valeur ne reste en
    clair). Seuls les placeholders exacts du vault sont protégés : un morceau qui ressemble à un
    placeholder sans en être un (``IP_PRIVATE_00110`` = ``IP_PRIVATE_001`` + ``10``) ne protège rien.
    Les coupures de ligne sont ignorées pendant la recherche (valeur repliée sur deux lignes)."""

    def __init__(self, entries: dict[str, str], is_known: Callable[[str], bool]) -> None:
        goto: list[dict[str, int]] = [{}]
        term: list[tuple[int, str, bool] | None] = [None]
        for key, placeholder in entries.items():
            node = 0
            for char in key:
                nxt = goto[node].get(char)
                if nxt is None:
                    nxt = len(goto)
                    goto.append({})
                    term.append(None)
                    goto[node][char] = nxt
                node = nxt
            boundary = len(key) < _MIN_SUBSTRING_LEN and _WORD_ONLY_RE.fullmatch(key) is not None
            term[node] = (len(key), placeholder, boundary)
        fail = [0] * len(goto)
        link = [0] * len(goto)  # plus proche suffixe propre qui est un mot (0 : aucun)
        queue: deque[int] = deque(goto[0].values())
        while queue:
            node = queue.popleft()
            for char, child in goto[node].items():
                state = fail[node]
                while state and char not in goto[state]:
                    state = fail[state]
                target = goto[state].get(char, 0)
                fail[child] = target
                link[child] = target if term[target] is not None else link[target]
                queue.append(child)
        self._goto, self._fail, self._term, self._link = goto, fail, term, link
        self._empty = not entries
        self._is_known = is_known
        self._known_length: dict[str, int] = {}

    def _exact_length(self, token: str) -> int:
        """Longueur du placeholder exact du vault qui commence ``token`` (0 : aucun)."""
        cached = self._known_length.get(token)
        if cached is None:
            cached = 0
            cut = token.rfind("_") + 1
            digits = token[cut:]
            for length in range(min(len(digits), _MAX_PLACEHOLDER_DIGITS), 2, -1):
                if length > 3 and digits[0] == "0":
                    continue  # ``{n:03d}`` ne produit jamais de zéro de tête au-delà de 3 chiffres
                if self._is_known(token[:cut] + digits[:length]):
                    cached = cut + length
                    break
            self._known_length[token] = cached
        return cached

    def _protected(self, text: str) -> list[tuple[int, int]]:
        spans = []
        for match in PLACEHOLDER_ANY_RE.finditer(text):
            length = self._exact_length(match.group())
            if length:
                spans.append((match.start(), match.start() + length))
        return spans

    def _scan(self, text: str) -> list[tuple[int, int, str, bool]]:
        goto, fail, term, link = self._goto, self._fail, self._term, self._link
        found: list[tuple[int, int, str, bool]] = []
        state = 0
        for index, char in enumerate(text.translate(_ASCII_LOWER)):
            nxt = goto[state].get(char)
            while nxt is None and state:
                state = fail[state]
                nxt = goto[state].get(char)
            state = nxt if nxt is not None else 0
            node = state if term[state] is not None else link[state]
            hops = 0
            while node and hops < _MAX_CHAIN:
                entry = term[node]
                assert entry is not None
                length, placeholder, boundary = entry
                found.append((index + 1 - length, index + 1, placeholder, boundary))
                node = link[node]
                hops += 1
        return found

    def _select(self, text: str, *, protect: bool) -> list[tuple[int, int, list[str]]]:
        """Intervalles à remplacer : (début, fin, placeholders), sans chevauchement entre eux."""
        found = self._scan(text)
        if not found:
            return []
        spans = self._protected(text) if protect else []
        starts = [start for start, _ in spans]
        ends = [end for _, end in spans]
        found.sort(key=lambda item: (item[0], -item[1]))
        size = len(text)
        groups: list[tuple[int, int, list[str]]] = []
        for start, end, placeholder, boundary in found:
            if boundary and (
                (start > 0 and _is_word_char(text[start - 1]))
                or (end < size and _is_word_char(text[end]))
            ):
                continue
            if spans and self._cuts_a_placeholder(spans, starts, ends, start, end):
                continue
            if groups and start < groups[-1][1]:
                group_start, group_end, placeholders = groups[-1]
                if end > group_end:  # dépasse : sa queue ne doit pas rester en clair
                    groups[-1] = (group_start, end, placeholders)
                    if placeholder not in placeholders:
                        placeholders.append(placeholder)
                continue
            groups.append((start, end, [placeholder]))
        return groups

    @staticmethod
    def _cuts_a_placeholder(
        spans: list[tuple[int, int]], starts: list[int], ends: list[int], start: int, end: int
    ) -> bool:
        """Vrai si ``[start, end)`` tombe dans un placeholder, ou en coupe la tête (le placeholder
        commence dans l'intervalle et le dépasse). Englober un placeholder est permis ; commencer
        dans la queue d'un placeholder aussi : la valeur réelle l'emporte et la tête du placeholder
        (``IP_PRIVATE_00`` dans ``IP_PRIVATE_0010.0.0.5``) reste telle quelle, sans valeur."""
        first = bisect_right(ends, start)  # premier placeholder qui finit après ``start``
        if first >= len(spans) or spans[first][0] >= end:
            return False
        if spans[first][0] < start and end <= spans[first][1]:
            return True  # à l'intérieur : on casserait un placeholder valide
        last_start, last_end = spans[bisect_left(starts, end) - 1]
        return last_end > end and last_start >= start

    def find(self, text: str) -> list[str]:
        """Placeholders des valeurs enregistrées contenues dans ``text``, sans doublon."""
        if self._empty or not text:
            return []
        seen: dict[str, None] = {}
        for _, _, placeholders in self._select(text, protect=False):
            seen.update(dict.fromkeys(placeholders))
        return list(seen)

    def scrub(self, text: str, *, wrapped_only: bool = False) -> str:
        """``wrapped_only`` : ne remplace que les valeurs coupées par une fin de ligne (avant la
        tokenisation, qui verrait sinon deux morceaux de la valeur au lieu d'une)."""
        if self._empty or not text:
            return text
        folded, origin = text, None
        if wrapped_only and "\n" not in text and "\r" not in text:
            return text  # rien n'a pu être coupé par une fin de ligne
        if "\n" in text or "\r" in text:  # valeur coupée par une fin de ligne : on la cherche repliée
            folded, origin = self._fold(text)
        groups = self._select(folded, protect=True)
        if not groups:
            return text
        parts: list[str] = []
        copied = 0
        for start, end, placeholders in groups:
            if origin is None:
                first, last = start, end
            else:
                first, last = self._unfold(origin, start), self._unfold(origin, end - 1) + 1
            if wrapped_only and last - first == end - start:
                continue
            parts.append(text[copied:first])
            parts.append("".join(placeholders))
            copied = last
        parts.append(text[copied:])
        return "".join(parts)

    @staticmethod
    def _fold(text: str) -> tuple[str, tuple[list[int], list[int]]]:
        """Texte sans fins de ligne, et la table (débuts repliés, débuts d'origine) de ses morceaux."""
        folded_starts: list[int] = []
        origin_starts: list[int] = []
        pieces: list[str] = []
        cursor = folded = 0
        for match in _LINE_BREAK_RE.finditer(text):
            if match.start() > cursor:
                folded_starts.append(folded)
                origin_starts.append(cursor)
                pieces.append(text[cursor : match.start()])
                folded += match.start() - cursor
            cursor = match.end()
        if cursor < len(text):
            folded_starts.append(folded)
            origin_starts.append(cursor)
            pieces.append(text[cursor:])
        return "".join(pieces), (folded_starts, origin_starts)

    @staticmethod
    def _unfold(origin: tuple[list[int], list[int]], index: int) -> int:
        folded_starts, origin_starts = origin
        piece = bisect_right(folded_starts, index) - 1
        return origin_starts[piece] + index - folded_starts[piece]


def _scrub_encoded(text: str, scrubber: _Scrubber) -> str:
    """Séquences base64 (en-tête Basic, JWT...) qui, décodées, contiennent une valeur enregistrée :
    remplacées par les placeholders de ce qu'elles contiennent. Les quatre alignements sont essayés :
    ``Basic+<blob>``, ``Bearer_<blob>``, ``//<blob>`` ou ``abc<blob>`` forment une seule suite dont
    le blob ne commence pas sur une frontière de quatre."""
    if scrubber._empty:  # noqa: SLF001
        return text

    def replace(match: re.Match[str]) -> str:
        run = _LINE_BREAK_RE.sub("", match.group()).rstrip("=").translate(_B64_URLSAFE)
        found: dict[str, None] = {}
        for skip in range(4):
            chunk = run[skip:]
            if len(chunk) % 4 == 1:
                chunk = chunk[:-1]
            if len(chunk) < 4:
                break
            try:
                decoded = base64.b64decode(chunk + "=" * (-len(chunk) % 4)).decode("utf-8", "replace")
            except ValueError:
                continue
            found.update(dict.fromkeys(scrubber.find(decoded)))
        return ":".join(found) if found else match.group()

    return _B64_RUN_RE.sub(replace, text)


_B64_URLSAFE = str.maketrans("-_", "+/")


def _registered_entries(vault: PrivacyVault) -> tuple[dict[str, str], dict[str, str]]:
    """(toutes les formes, formes des secrets seuls) -> placeholder, clés en minuscules ASCII.

    Le vault n'expose pas de liste : les placeholders sont numérotés par catégorie sans trou, on les
    parcourt jusqu'au premier inconnu. ``allow_secret=True`` ne sert ici qu'à fabriquer l'aiguille de
    masquage : la valeur n'est ni renvoyée, ni journalisée, ni conservée après l'appel."""
    secrets: list[tuple[str, str]] = []
    others: list[tuple[str, str]] = []
    for category in Category:
        number = 1
        while True:
            placeholder = f"{category.value}_{number:03d}"
            if vault.category_of(placeholder) is None:
                break
            number += 1
            value = vault.rehydrate(placeholder, allow_secret=True)
            if not value:
                continue
            is_secret = category is Category.CRED or vault.rehydrate(placeholder) is None
            (secrets if is_secret else others).append((value, placeholder))
    secret_entries: dict[str, str] = {}
    all_entries: dict[str, str] = {}
    for value, placeholder in secrets:
        for form in _variants(value):
            key = form.translate(_ASCII_LOWER)
            secret_entries.setdefault(key, placeholder)
            all_entries.setdefault(key, placeholder)
    for value, placeholder in others:
        for form in _variants(value):
            all_entries.setdefault(form.translate(_ASCII_LOWER), placeholder)
    return all_entries, secret_entries


# =================================================================================================
# Commande : analyseur shell
# =================================================================================================

_MAX_DEPTH = 24  # imbrications $( ) ${ } `` ouvertes en même temps ; au-delà : commande refusée
_MAX_INNER_DEPTH = 3  # ``bash -c`` dans ``ssh`` dans ``eval``... ; au-delà : commande refusée

# Caractères qui changent l'état de l'analyseur hors citation. ``$`` ne compte que suivi de ``(``,
# ``{``, ``'`` ou ``"`` : ``$VAR`` et ``$PH`` restent du texte ordinaire (le test d'adjacence à ``$``
# est fait sur le placeholder).
_SPECIAL_RE = re.compile(r"""[ \t\r\n\\'"`;&|()<>#}]|\$(?=[({'"])""")
_DQ_SPECIAL_RE = re.compile(r'["\\$`]')


@dataclass(slots=True)
class _Occ:
    """Un placeholder dans la commande."""

    start: int  # intervalle [start, end) dans la commande brute
    end: int
    ph: str
    ctx: str  # "U" non cité, "S" entre ', "D" entre ", "X" contexte complexe (valeur simple seule)
    kind: str  # "arg", "comment", "heredoc", "herestring", "varref"
    word: int  # index dans _Lexer.words (-1 : aucun)
    offset: int  # position dans le texte décodé du mot


@dataclass(slots=True)
class _Word:
    idx: int
    stmt: int
    text: str = ""  # texte décodé : citations retirées, ``\x01`` pour ce qui vient d'une substitution
    occs: list[int] = field(default_factory=list)
    redir: str | None = None  # opérateur dont ce mot est la cible


@dataclass(slots=True)
class _Stmt:
    args: list[int] = field(default_factory=list)  # mots hors cibles de redirection


class _Lexer:
    """Découpe une commande en statements/mots/placeholders en suivant les états de citation.

    Passe unique, linéaire (les suites de caractères ordinaires sont avalées d'un bloc, les
    substitutions imbriquées sont bornées par ``_MAX_DEPTH``). ``failed`` se renseigne quand la
    commande ne peut pas être lue avec certitude : l'appelant refuse alors tous les placeholders."""

    def __init__(self, text: str) -> None:
        self.s = text
        self.n = len(text)
        spans = [match.span() for match in PLACEHOLDER_ANY_RE.finditer(text)]
        self.ph_starts = [start for start, _ in spans]
        self.ph_end = dict(spans)
        self.words: list[_Word] = []
        self.stmts: list[_Stmt] = []
        self.occs: list[_Occ] = []
        self.code_texts: list[str] = []  # corps de heredoc : du code potentiel, à analyser
        self.failed: str | None = None
        self._pending: list[tuple[str, bool]] = []  # heredocs ouverts : (délimiteur, ``<<-``)

    def run(self) -> None:
        self._lex(0, None, 0)

    def _region(self, start: int, end: int, kind: str) -> None:
        """Placeholders de ``[start, end)`` (commentaire, corps de heredoc) : contexte complexe."""
        index = bisect_left(self.ph_starts, start)
        while index < len(self.ph_starts) and self.ph_starts[index] < end:
            begin = self.ph_starts[index]
            stop = self.ph_end[begin]
            self.occs.append(_Occ(begin, stop, self.s[begin:stop], "X", kind, -1, 0))
            index += 1

    def _heredoc_bodies(self, i: int) -> int:
        s, n = self.s, self.n
        for delimiter, strip_tabs in self._pending:
            body_start = i
            body_end = n
            while i < n:
                eol = s.find("\n", i)
                line_end = n if eol == -1 else eol
                line = s[i:line_end].rstrip("\r")
                if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                    body_end = i
                    i = min(line_end + 1, n)
                    break
                i = line_end + 1
            else:
                i = n
            self._region(body_start, body_end, "heredoc")
            if body_end > body_start:
                self.code_texts.append(s[body_start:body_end])
        self._pending = []
        return i

    def _lex(self, i: int, closer: str | None, depth: int) -> int:  # noqa: C901
        s, n = self.s, self.n
        ph_starts, ph_end = self.ph_starts, self.ph_end
        nph = len(ph_starts)
        nested = depth > 0
        word: _Word | None = None
        parts: list[str] = []
        length = 0
        cur_stmt = -1
        redir: str | None = None

        def ensure_word() -> _Word:
            nonlocal word, cur_stmt
            if word is None:
                if cur_stmt < 0:
                    cur_stmt = len(self.stmts)
                    self.stmts.append(_Stmt())
                word = _Word(len(self.words), cur_stmt)
                self.words.append(word)
            return word

        def add(text: str) -> None:
            nonlocal length
            ensure_word()
            parts.append(text)
            length += len(text)

        def record(start: int, end: int, ctx: str, kind: str = "arg") -> None:
            nonlocal length
            current = ensure_word()
            if kind == "arg" and redir == "<<<":
                kind = "herestring"
            current.occs.append(len(self.occs))
            self.occs.append(
                _Occ(start, end, s[start:end], "X" if nested else ctx, kind, current.idx, length)
            )
            parts.append(s[start:end])
            length += end - start

        def end_word() -> None:
            nonlocal word, parts, length, redir
            if word is None:
                return
            word.text = "".join(parts)
            if redir is None:
                self.stmts[word.stmt].args.append(word.idx)
            else:
                word.redir = redir
                if redir in ("<<", "<<-"):
                    self._pending.append((word.text, redir == "<<-"))
                redir = None
            word = None
            parts = []
            length = 0

        def end_stmt() -> None:
            nonlocal cur_stmt, redir
            cur_stmt = -1
            redir = None

        varname_end = -1  # fin du dernier nom de variable ``$NOM...`` dont un placeholder fait partie

        def varref_at(begin: int, segment_start: int) -> bool:
            """Le placeholder en ``begin`` fait-il partie d'un nom de variable (``$PH``, ``${PH``,
            ``$ABC_PH``, ``$PH1PH2``) ? ``segment_start`` : début du texte littéral qui le précède."""
            if begin == varname_end or s.startswith("${", begin - 2) or s[begin - 1 : begin] == "$":
                return True
            if begin > segment_start:
                if segment_start == varname_end or s[segment_start - 1 : segment_start] == "$":
                    # ``$PH1xPH2`` (le nom se poursuit) ou ``$X<PH>`` (le ``$`` précède le texte lu)
                    return _IDENT_TAIL_RE.fullmatch(s, segment_start, begin) is not None
                segment = s[segment_start:begin]
                dollar = segment.rfind("$")
                return dollar != -1 and _IDENT_TAIL_RE.fullmatch(segment, dollar + 1) is not None
            return False

        def emit_quoted(start: int, end: int, ctx: str) -> None:
            """Texte littéral ``s[start:end]`` d'une citation, placeholders compris."""
            nonlocal varname_end
            index = bisect_left(ph_starts, start)
            cursor = start
            while index < nph and ph_starts[index] < end:
                begin = ph_starts[index]
                if begin > cursor:
                    add(s[cursor:begin])
                if ctx != "S" and varref_at(begin, cursor):
                    record(begin, ph_end[begin], "X", "varref")
                    varname_end = ph_end[begin]
                else:
                    before = s[begin - 1] if begin > 0 else ""
                    record(begin, ph_end[begin], "X" if ctx != "S" and before == "\\" else ctx)
                cursor = ph_end[begin]
                index += 1
            if end > cursor:
                add(s[cursor:end])

        def substitution(start: int, stop_char: str) -> int:
            if depth + 1 > _MAX_DEPTH:
                self.failed = "substitutions imbriquées trop profondes"
                return n
            add("\x01")  # texte inconnu : jamais un hôte de confiance
            return self._lex(start, stop_char, depth + 1)

        k = bisect_left(ph_starts, i)
        run_start = i  # début du dernier texte ordinaire lu (``varref_at``)
        special = -1  # prochain caractère spécial connu (recherché une fois, pas à chaque placeholder)
        while i < n and self.failed is None:
            if special < i:
                match = _SPECIAL_RE.search(s, i)
                special = match.start() if match else n
            stop = special
            while k < nph and ph_starts[k] < i:
                k += 1
            if k < nph and ph_starts[k] < stop:
                stop = ph_starts[k]
            if stop > i:
                add(s[i:stop])
                run_start = i
                i = stop
                continue
            if k < nph and ph_starts[k] == i:  # placeholder en texte ordinaire
                end = ph_end[i]
                if varref_at(i, run_start):
                    record(i, end, "X", "varref")
                    varname_end = end
                else:
                    record(i, end, "U")
                i = end
                continue
            char = s[i]
            if char in " \t\r":
                end_word()
                i += 1
            elif char == "\n":
                end_word()
                end_stmt()
                i += 1
                if self._pending:
                    i = self._heredoc_bodies(i)
            elif char == "\\":
                if i + 1 >= n:
                    add("\\")
                    i += 1
                elif s[i + 1] == "\n":
                    i += 2  # continuation de ligne
                elif i + 1 in ph_end:  # ``\PH`` : le placeholder suit un échappement
                    end = ph_end[i + 1]
                    record(i + 1, end, "X")
                    i = end
                else:
                    add(s[i + 1])
                    i += 2
            elif char == "'":
                end = s.find("'", i + 1)
                if end == -1:
                    self.failed = "guillemet simple ouvert"
                    break
                ensure_word()
                emit_quoted(i + 1, end, "S")
                i = end + 1
            elif char == '"':
                ensure_word()
                pos = i + 1
                while True:
                    inner = _DQ_SPECIAL_RE.search(s, pos)
                    if inner is None:
                        self.failed = "guillemet double ouvert"
                        return n
                    q = inner.start()
                    emit_quoted(pos, q, "D")
                    c = s[q]
                    if c == '"':
                        i = q + 1
                        break
                    if c == "\\":
                        nxt = s[q + 1] if q + 1 < n else ""
                        if nxt and nxt in '$`"\\':
                            add(nxt)
                            pos = q + 2
                        elif nxt == "\n":
                            pos = q + 2
                        else:
                            add("\\")
                            pos = q + 1
                    elif c == "`":
                        pos = substitution(q + 1, "`")
                    elif q + 1 < n and s[q + 1] == "(":
                        pos = substitution(q + 2, ")")
                    elif q + 1 < n and s[q + 1] == "{":
                        pos = substitution(q + 2, "}")
                    else:
                        add("$")
                        pos = q + 1
                    if self.failed is not None:
                        return n
            elif char == "$":
                nxt = s[i + 1]
                if nxt == "(":
                    i = substitution(i + 2, ")")
                elif nxt == "{":
                    i = substitution(i + 2, "}")
                elif nxt == "'":  # $'...' : échappements ANSI-C, contexte complexe
                    j = i + 2
                    while j < n and s[j] != "'":
                        j += 2 if s[j] == "\\" else 1
                    if j >= n:
                        self.failed = "chaîne $'...' ouverte"
                        break
                    ensure_word()
                    add("\x01")  # ``$'\x65vil'`` : texte décodé par le shell, donc inconnu ici
                    emit_quoted(i + 2, j, "X")
                    i = j + 1
                else:  # $"..." : ``$`` ignoré, les guillemets suivent
                    ensure_word()
                    i += 1
            elif char == "`":
                if closer == "`":
                    end_word()
                    end_stmt()
                    return i + 1
                i = substitution(i + 1, "`")
            elif char == ")":
                end_word()
                end_stmt()
                if closer == ")":
                    return i + 1
                i += 1
            elif char == "}":
                if closer == "}":
                    end_word()
                    end_stmt()
                    return i + 1
                add("}")
                i += 1
            elif char == "(":
                end_word()
                end_stmt()
                i += 1
            elif char == ";":
                end_word()
                end_stmt()
                i += 1
            elif char == "&":
                end_word()
                if s.startswith("&>", i):
                    redir = "&>>" if s.startswith("&>>", i) else "&>"
                    i += len(redir)
                else:
                    end_stmt()
                    i += 2 if s.startswith("&&", i) else 1
            elif char == "|":
                end_word()
                end_stmt()
                i += 2 if i + 1 < n and s[i + 1] in "|&" else 1
            elif char in "<>":
                if word is not None and not word.occs and "".join(parts).isdigit():
                    redir = "fd"  # ``2>file`` : le 2 est un descripteur, pas un argument
                end_word()
                if s.startswith("<<<", i):
                    operator = "<<<"
                elif s.startswith("<<-", i):
                    operator = "<<-"
                elif s.startswith("<<", i):
                    operator = "<<"
                elif s.startswith(">>", i):
                    operator = ">>"
                elif i + 1 < n and s[i + 1] in "&|>" or s.startswith("<>", i):
                    operator = s[i : i + 2]
                else:
                    operator = char
                redir = operator
                i += len(operator)
            else:  # "#"
                if word is None:
                    end = s.find("\n", i)
                    end = n if end == -1 else end
                    self._region(i, end, "comment")
                    i = end
                else:
                    add("#")
                    i += 1
        if self.failed is not None:
            return n
        end_word()
        end_stmt()
        if closer is not None:
            self.failed = "substitution non fermée"
        return n


# =================================================================================================
# Commande : destinations, positions, secrets
# =================================================================================================

_HOST_CAPABLE = frozenset(
    {Category.IP_PRIVATE, Category.IP_PUBLIC, Category.HOST_INTERNAL, Category.DOMAIN, Category.URL}
)
# Valeur qu'aucune couche (shell, code, URL) ne peut interpréter autrement que littéralement.
_PLAIN_RE = re.compile(r"[A-Za-z0-9_@%+=:./-]+")
_HOST_VALUE_RE = re.compile(r"[A-Za-z0-9._:%\[\]-]+")
_UNSAFE_URL_VALUE_RE = re.compile(r"[/?#\\\x00-\x1f\x7f]")  # userinfo
_UNSAFE_PATH_VALUE_RE = re.compile(r"[?#\\\x00-\x1f\x7f]")  # chemin
_ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
_IDENT_TAIL_RE = re.compile(r"[A-Za-z0-9_]*")

_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://")
_URL_END_RE = re.compile(r"[\s<>\"'`]")
_DEVTCP_RE = re.compile(r"/dev/(?:tcp|udp)/([^/\s]+)")
_PATH_PH_RE = re.compile(r"PATH_\d{3,}")
_HOST_CHARS_RE = re.compile(r"[A-Za-z0-9._-]+")
_BRACKET_RE = re.compile(r"\[[0-9A-Fa-f:.]+\]")
_IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_FLAG_PREFIX_RE = re.compile(r"--?[A-Za-z][\w-]*=|-[A-Za-z]|[A-Za-z_]\w*=")
_AUTHORITY_RE = re.compile(
    r"(?:(?P<ui>[^\s@/?#]+)@)?(?P<host>[\w.-]+|\[[0-9A-Fa-f:.]+\])"
    r"(?P<port>:[^\s/?#]*)?(?P<rest>[/?#].*)?",
    re.DOTALL,
)
_QUOTED_LITERAL_RE = re.compile(r"""(?<=['"])[A-Za-z0-9._@:/?#%=&+~-]{1,255}(?=['"])""")
_WHITESPACE_RE = re.compile(r"\s")
_DOT_LOOKALIKES = {0x3002: ".", 0xFF0E: ".", 0xFF61: "."}  # points que les résolveurs IDNA lisent comme ``.``

_PRINT_TOKEN_RE = re.compile(
    r"(?<![\w.-])(?:echo|printf|print|puts|say|println|writeln|Write-Host|Write-Output)(?![\w.-])"
    r"|(?<![\w.-])console\.(?:log|info|warn|error)(?![\w.-])"
)
_PRINT_HINT_RE = re.compile(r"echo|print|puts|say|Write-|console")  # filtre rapide avant le motif complet
_PRINT_ONLY = frozenset({"echo", "printf", "print", "puts", "say"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh"})
_REMOTE_SHELLS = frozenset({"ssh", "su", "runuser", "watch"})
_INTERPRETER_RE = re.compile(
    r"(?:python[\d.]*|pypy[\d.]*|perl|ruby|node|nodejs|php|lua|awk|gawk|mawk|nawk|sed|osascript|"
    r"pwsh|powershell|tclsh|rscript|julia|groovy|deno|bun)"
)
_COMMAND_FLAG_RE = re.compile(r"-[A-Za-z]*c[A-Za-z]*")
_CODE_LIKE_RE = re.compile(r"[^A-Za-z0-9_@%+=:,./~-]")
_RESERVED = frozenset({"!", "{", "then", "do", "else", "elif", "if", "while", "until", "time"})
_WRAPPERS: dict[str, frozenset[str]] = {
    "sudo": frozenset("-u -g -h -p -C -D -R -T -U -r -t".split()),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S"}),
    "nice": frozenset({"-n"}),
    "ionice": frozenset({"-c", "-n", "-p"}),
    "timeout": frozenset({"-s", "-k"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "xargs": frozenset("-I -n -P -L -d -s -a -E".split()),
    "sshpass": frozenset({"-p", "-f", "-d", "-P"}),
    "exec": frozenset({"-a"}),
    "nohup": frozenset(),
    "command": frozenset(),
    "builtin": frozenset(),
    "setsid": frozenset(),
    "unbuffer": frozenset(),
    "torsocks": frozenset(),
    "proxychains": frozenset(),
    "proxychains4": frozenset({"-f"}),
}
_DURATION_RE = re.compile(r"\d+(?:\.\d+)?[smhd]?")

# FRONTIÈRE : la reconnaissance des destinations dans une chaîne shell (tout ce qui suit) est AU MIEUX
# et échoue fermé : dans le doute, on retient la valeur. Le contrôle d'exfiltration qui fait autorité,
# typé, est la couche structurée des outils MCP (Tâche 5), où l'hôte est un paramètre déclaré et non un
# mot à deviner dans une ligne de commande.
#
# Un mot pointé n'est pas pour autant un nom d'hôte : ``scan.nmap``, ``exploit.py``, ``http.server``.
# On ne retient comme domaine, dans une commande qui n'est pas un client réseau, que ce dont la
# dernière étiquette n'est pas une extension de fichier ou un suffixe d'identifiant ; tout le reste
# est un hôte possible (échec fermé : ``evil.ninja``, ``attacker.sh`` hors client sont des hôtes).
# Seules des extensions qui ne sont pas des TLD réels : ``java``, ``target``, ``pid``, ``swift``,
# ``key``... sont des suffixes du domaine public et restent des hôtes (``evil.pid`` est un nom).
_NOT_A_HOST_SUFFIX = frozenset(
    (
        "txt log conf cfg ini json jsonl xml yaml yml toml csv tsv html htm xhtml css js jsx ts tsx "
        "php phtml asp aspx jsp jspx cgi sql sqlite bak orig tmp swp out err pcap pcapng pdf docx "
        "xls xlsx ppt pptx jpg jpeg png gif svg ico bmp exe dll bin elf obj class jar war ear gz "
        "tgz xz bz2 tar rar 7z go rb bat cmd vbs lua tcl ldif pem crt cer csr pfx ovpn env whl egg "
        "pyc pyo rst adoc ipynb c h hpp cpp kt nmap gnmap lst potfile dmp ntlm sam kdbx rc yar "
        "yara server service socket timer mount slice scope desktop mp3 mp4 avi wav iso deb rpm "
        "apk ipa dmg msi lnk "
        # Extensions de wordlist / sortie / données courantes : des noms de fichier, pas des hôtes
        # (restaurées après avoir été retirées par erreur). ``pid``/``java``/``target``/``swift`` sont
        # de vrais TLD du domaine public et restent des hôtes.
        "hash hashes dict dic dat key list rules rule lib sys old doc cap lock session sess img"
    ).split()
)
# Extensions de fichier qui sont aussi des TLD réels : ``attacker.sh`` peut être un hôte.
_AMBIGUOUS_SUFFIX = frozenset("py sh pl md so rs cc ps pm zip mov".split())
_NUMERIC_HOST_RE = re.compile(r"(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,3}")


def _parse_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Adresse IP d'un hôte écrit sous n'importe quelle forme que ``connect`` accepterait : décimale
    (``134744072``), hexadécimale, octale, abrégée (``127.1``), crochets, IPv4-mappée. ``None`` si
    ce n'est pas une adresse."""
    text = host.strip("[]").split("%", 1)[0]
    if not text or len(text) > 64:
        return None
    address: ipaddress.IPv4Address | ipaddress.IPv6Address
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        if _NUMERIC_HOST_RE.fullmatch(text) is None:
            return None
        try:
            address = ipaddress.IPv4Address(socket.inet_aton(text))
        except (OSError, ValueError):
            return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _fold_width(text: str) -> str:
    """Chiffres et points pleine largeur, points idéographiques : lus comme ASCII (même longueur)."""
    if text.isascii():
        return text
    out = []
    for char in text:
        folded = char if char.isascii() else unicodedata.normalize("NFKC", char)
        out.append(folded if len(folded) == 1 else char)
    return "".join(out).translate(_DOT_LOOKALIKES)


_INNER_BRACE_RE = re.compile(r"\{([^{}]*)\}")
_BRACE_RANGE_RE = re.compile(r"(-?\d{1,4}|[A-Za-z])\.\.(-?\d{1,4}|[A-Za-z])")
_BRACE_LIMIT = 64
_GLOB_RE = re.compile(r"\[[^\[\]]{1,64}\]|[*?]")
_TOKEN_SPLIT_RE = re.compile(r"[^\w.@:-]+")
_PROTO_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{1,15}:(?!:)")  # ``TCP:hôte:port`` (socat, curl)
_MAX_TOKENS = 5000


def _brace_expansions(text: str) -> list[str] | None:
    """Ce que le shell (ou curl) fait de ``{a,b}`` et ``{1..3}`` ; ``None`` si trop de résultats."""
    if len(text) > 4096:
        return None
    work, done = [text], []
    while work:
        current = work.pop()
        match = _INNER_BRACE_RE.search(current)
        if match is None:
            done.append(current)
        else:
            body = match.group(1)
            if "," in body:
                options = body.split(",")
            elif (span := _BRACE_RANGE_RE.fullmatch(body)) is not None:
                first, last = span.groups()
                if first.lstrip("-").isdigit() and last.lstrip("-").isdigit():
                    low, high = int(first), int(last)
                    step = 1 if high >= low else -1
                    options = [str(n) for n in range(low, high + step, step)]
                else:
                    low, high = ord(first), ord(last)
                    step = 1 if high >= low else -1
                    options = [chr(n) for n in range(low, high + step, step)]
            else:
                options = [body]  # ``{évil.ninja}`` : bash le garde tel quel, curl en fait ``évil.ninja``
            work.extend(current[: match.start()] + option + current[match.end() :] for option in options)
        if len(work) + len(done) > _BRACE_LIMIT:
            return None
    return done


def _is_port_range(text: str) -> bool:
    """``80``, ``20-25`` : numéros de port (au plus 5 chiffres chacun, pas de conversion géante)."""
    return _PORT_RANGE_RE.fullmatch(text) is not None and all(
        len(part) <= 5 and int(part) <= 65535 for part in text.split("-")
    )


def _host_class(host: str) -> str:
    """``ip`` (toute base), ``domain``, ``ambiguous`` (``x.sh``), ``file`` (``x.txt``), ``single``
    (une étiquette) ou ``other``."""
    if host.startswith("["):
        return "ip"
    host = host.removesuffix(".")  # ``evil.test.`` : nom pleinement qualifié
    if _NUMERIC_HOST_RE.fullmatch(host):
        count = host.count(".") + 1
        hexa = host[:2] in ("0x", "0X")
        # Trois champs ou plus : toujours une IP, même ``2.4.49`` (une version). Ce surplus de retenue
        # est VOULU (échec fermé) et ne change pas. Deux champs : une IP dès que la forme est un
        # ``inet_aton`` valide (``10.1`` = 10.0.0.1, ``8.2056`` = 8.8.8.8, ``52.257``) ; seul le premier
        # octet nul (``0.5``) reste un nombre ordinaire. ``curl 10.1`` joint vraiment 10.0.0.1 : échec fermé.
        if count >= 3 or (count == 1 and (hexa or host.isdigit())) or count == 2:
            address = _parse_address(host)
            if address is not None and address.packed[0] != 0:  # 0.x.y.z : nombre ordinaire
                return "ip"
        return "other"
    labels = host.split(".")
    if len(labels) == 1:
        return "single" if re.fullmatch(r"[^\W\d_][\w-]*", host) else "other"
    if not all(labels):
        return "other"
    tld = labels[-1].lower()
    if re.fullmatch(r"xn--[a-z0-9-]{1,59}", tld) or (not tld.isascii() and tld.isalpha()):
        return "domain"  # TLD punycode ou non ASCII (``рф``, ``中国``)
    if not (tld.isalpha() and tld.isascii() and 2 <= len(tld) <= 63):
        return "other"
    if tld in _AMBIGUOUS_SUFFIX:
        return "ambiguous"
    return "file" if tld in _NOT_A_HOST_SUFFIX else "domain"


def _value_host(value: str) -> str:
    """Hôte d'une valeur de vault : elle-même, ou l'hôte d'une URL / d'un ``hôte/chemin``."""
    text = value.split("://", 1)[-1]
    text = re.split(r"[/?#]", text, maxsplit=1)[0].rsplit("@", 1)[-1]
    if text.startswith("["):
        return text[1 : text.find("]")] if "]" in text else text
    return text.split(":", 1)[0] if text.count(":") == 1 else text


class _Scope:
    """Périmètre autorisé de la campagne : seuls ces hôtes (et le loopback) reçoivent des données.

    Entrées : placeholders (``IP_PRIVATE_001``), hôtes, domaines (le domaine et ses sous-domaines),
    IP ou réseaux CIDR. Vide ou absent : le loopback seul. Le vault ne décide rien : un hôte vu dans
    une sortie d'outil est enregistré (donc tokenisé) sans être pour autant dans le périmètre."""

    def __init__(self, entries: Iterable[str] | None, view: "_VaultView") -> None:
        self.placeholders: set[str] = set()
        self.networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.domains: set[str] = set()
        for entry in entries or ():
            text = entry.strip()
            if PLACEHOLDER_ANY_RE.fullmatch(text):
                self.placeholders.add(text)
                info = view.info(text)
                if not info.known or info.secret or not info.value:
                    continue
                text = _value_host(info.value)
            text = text.lower().removeprefix("*.").strip(".")
            if not text:
                continue
            address = None if "/" in text else _parse_address(text)
            if address is not None:  # une adresse, sous n'importe quelle forme (mappée, décimale...)
                self.networks.append(ipaddress.ip_network(address))
                continue
            try:
                self.networks.append(ipaddress.ip_network(text, strict=False))
            except ValueError:
                self.domains.add(text)

    def contains(self, host: str) -> bool:
        text = host.lower().removesuffix(".")
        if not text or len(text) > 255:
            return False
        address = _parse_address(text)
        if address is not None:
            return (
                address.is_loopback
                or address.is_unspecified
                or any(address in net for net in self.networks if net.version == address.version)
            )
        if text == "localhost" or text.endswith(".localhost") or text in self.domains:
            return True
        labels = text.split(".")
        return any(".".join(labels[i:]) in self.domains for i in range(1, len(labels)))


# Mots qui ne sont jamais un nom d'hôte : verbes HTTP, types d'enregistrement DNS.
_NON_HOST_WORDS = frozenset(
    "GET POST PUT DELETE PATCH HEAD OPTIONS TRACE CONNECT A AAAA MX NS TXT SOA CNAME PTR ANY "
    "AXFR IXFR SRV CAA DS DNSKEY IN".split()
)
_PORT_RANGE_RE = re.compile(r"\d+(?:-\d+)?")
_SLASH_OPTION_RE = re.compile(r"/([A-Za-z]+):(.+)")  # ``xfreerdp /v:hôte``
_ASSIGN_VALUE_RE = re.compile(r"[A-Za-z_][\w.-]*=")
# Indices de position d'hôte, sans table d'outils : le mot précède un numéro de port
# (``nc évil 4444``), suit une option dont le nom dit « hôte » (``-h``, ``--target``...), est le
# premier ou le dernier mot littéral d'une commande qui n'est pas locale.
_CUE_PORT, _CUE_FLAG, _CUE_FIRST, _CUE_LAST = 1, 2, 4, 8
_HOST_FLAG_SHORT = frozenset({"-h", "-H", "-x", "-J"})  # option seule : ``-h db`` (pas ``-sV``, ``-tcp``)
_HOST_FLAG_GLUED = frozenset({"-h"})  # option collée : ``-hdb``
_HOST_FLAG_LONG_RE = re.compile(
    # ``url`` ancré à ``--url``/``--url=`` : ``--data-urlencode``/``--url-query`` ne sont pas des hôtes.
    r"host|server|target|(?:^|-)url(?=$|=)|uri|addr|proxy|remote|connect|resolve|endpoint|domain|"
    r"peer|dest|site|node|(?:^|-)ip(?:$|-)|via|jump",
    re.IGNORECASE,
)
# Options dont la VALEUR est une donnée (corps, en-tête, formulaire, referer, agent, fichier chargé),
# jamais une destination réseau : un placeholder d'hôte qui y apparaît est une donnée (retenu sous
# ``data_taint``), pas la cible de la commande. ``-H`` est aussi un drapeau d'hôte (wget span-hosts) :
# les deux coexistent (l'indice d'hôte sert le tainting des littéraux, le marquage « donnée » empêche
# de restituer un placeholder d'hôte vers l'inconnu).
_DATA_FLAG_SHORT = frozenset({"-d", "-e", "-F", "-A", "-T", "-H"})
_DATA_FLAG_LONG_RE = re.compile(
    r"data|form|header|referer|referrer|agent|cookie|payload|body|post|upload|query", re.IGNORECASE
)
# Commandes qui n'ouvrent pas de connexion à partir de leurs mots nus : seuls les mots littéraux
# ambigus (``exploit.py``, ``run.sh``) y restent des fichiers. Un oubli ici ne coûte que de la
# retenue en trop (un mot de plus est lu comme un hôte), jamais une fuite.
_LOCAL_COMMANDS = frozenset(
    "echo printf cat ls cd pwd grep egrep fgrep rg sed awk cut sort uniq head tail tr wc find xargs "
    "tar gzip gunzip zip unzip bzip2 xz cp mv rm mkdir rmdir touch chmod chown ln diff cmp file stat "
    "date env export set unset test true false sleep read tee base64 xxd hexdump strings jq yq less "
    "more man which type source eval exec make gcc cc g++ git vim nano code sudo".split()
)


@dataclass(slots=True)
class _PhInfo:
    known: bool
    secret: bool = False
    category: Category | None = None
    value: str | None = None  # valeur d'un placeholder non secret (jamais d'un secret)


class _VaultView:
    """Accès au vault pour une analyse : caches locaux à l'appel, aucune valeur conservée au-delà."""

    def __init__(self, vault: PrivacyVault) -> None:
        self.vault = vault
        self._info: dict[str, _PhInfo] = {}
        self._secret_values: dict[str, str | None] = {}

    def info(self, placeholder: str) -> _PhInfo:
        cached = self._info.get(placeholder)
        if cached is None:
            category = self.vault.category_of(placeholder)
            if category is None:
                cached = _PhInfo(False)
            elif category is Category.CRED:
                cached = _PhInfo(True, True, category)
            else:
                value = self.vault.rehydrate(placeholder)
                cached = _PhInfo(True, value is None, category, value)
            self._info[placeholder] = cached
        return cached

    def secret_value(self, placeholder: str) -> str | None:
        """Valeur d'un secret : ``allow_secret=True`` n'est demandé qu'ici, après les contrôles."""
        if placeholder not in self._secret_values:
            self._secret_values[placeholder] = self.vault.rehydrate(placeholder, allow_secret=True)
        return self._secret_values[placeholder]


class _Scanner:
    """Analyse d'une commande lue : destinations, parties d'URL, statements.

    Deux niveaux de retenue. ``tainted`` : une destination qui n'est pas un hôte de vaut (littéral
    hors périmètre, hôte construit, illisible) : aucun placeholder ne part. ``data_taint`` : une
    destination qui est un placeholder d'hôte hors périmètre : l'hôte lui-même est restitué (c'est
    la cible de la commande), tout le reste (identifiants, chemins, autres valeurs) est retenu."""

    def __init__(
        self,
        lexer: _Lexer,
        view: _VaultView,
        scope: _Scope,
        *,
        outer: bool,
        depth: int,
        budget: list[int],
    ) -> None:
        self.lx = lexer
        self.view = view
        self.scope = scope
        self.outer = outer  # vrai pour la commande elle-même (positions), faux pour du code interne
        self.depth = depth
        self.budget = budget
        self.tainted = False
        self.data_taint = False
        self.complex = False  # illisible : on retient tout
        self.withhold: dict[int, str] = {}  # occurrence -> raison (position)
        self.part: dict[int, str] = {}  # occurrence -> partie d'URL
        self.cue: dict[int, int] = {}  # mot -> indices de position d'hôte (``_CUE_*``)
        self.data_words: set[int] = set()  # mots qui sont la valeur d'une option « donnée » (-d, -H...)
        self._host_is_data = False  # vrai pendant l'analyse d'un mot « donnée » : son hôte est retenu
        self._code_only: set[int] = set()  # mots de code d'un interpréteur : pas de lecture libre
        self.exec_word: dict[int, int] = {}  # statement -> mot de la commande
        self.print_from: dict[int, tuple[int, int]] = {}  # statement -> (mot, offset) d'impression
        self._verdicts: dict[tuple[str, str], str] = {}
        self._inner_texts: list[str] = []

    # -- statements -----------------------------------------------------------------------------

    def _statements(self) -> None:
        lx = self.lx
        for index, stmt in enumerate(lx.stmts):
            args = [lx.words[i] for i in stmt.args]
            pos = 0
            while pos < len(args):
                text = args[pos].text
                base = text.rsplit("/", 1)[-1].lower()
                if _ASSIGN_RE.match(text):
                    pos += 1
                elif base in _RESERVED:
                    pos += 1
                elif base in _WRAPPERS:
                    value_options = _WRAPPERS[base]
                    pos += 1
                    while pos < len(args) and args[pos].text.startswith("-"):
                        option = args[pos].text
                        pos += 1
                        if option in value_options:
                            pos += 1
                    if base == "timeout" and pos < len(args) and _DURATION_RE.fullmatch(args[pos].text):
                        pos += 1
                else:
                    break
            if pos >= len(args):
                continue
            exec_word = args[pos]
            name = exec_word.text.rsplit("/", 1)[-1].lower()
            self.exec_word[index] = exec_word.idx
            if name in _PRINT_ONLY:
                self.print_from[index] = (exec_word.idx, 0)
            else:
                for word in args[pos + 1 :]:
                    if _PRINT_HINT_RE.search(word.text):
                        hit = _PRINT_TOKEN_RE.search(word.text)
                        if hit is not None:
                            self.print_from[index] = (word.idx, hit.end())
                            break
            self._cues(name, args[pos + 1 :])
            self._code_words(name, args[pos + 1 :])

    def _cues(self, name: str, args: list[_Word]) -> None:
        """Indices de position d'hôte pour les mots d'une commande (voir ``_CUE_*``)."""
        local = name in _LOCAL_COMMANDS or name in _SHELLS or _INTERPRETER_RE.fullmatch(name)
        literal: list[_Word] = []
        for index, word in enumerate(args):
            text = word.text
            cue = 0
            following = args[index + 1].text if index + 1 < len(args) else ""
            if following and following[0] != "-" and _is_port_range(following):
                cue |= _CUE_PORT
            previous = args[index - 1].text if index else ""
            if previous.startswith("-") and text[:1] != "-":
                if previous in _HOST_FLAG_SHORT or (
                    previous.startswith("--") and _HOST_FLAG_LONG_RE.search(previous)
                ):
                    cue |= _CUE_FLAG
                if previous in _DATA_FLAG_SHORT or (
                    previous.startswith("--")
                    and "=" not in previous  # ``--data=x`` a déjà avalé sa valeur ; le mot suivant est positionnel
                    and _DATA_FLAG_LONG_RE.search(previous)
                    and not _HOST_FLAG_LONG_RE.search(previous)
                ):
                    self.data_words.add(word.idx)
            if text.startswith("--") and "=" in text:  # ``--post-data=http://IP/`` : valeur collée
                flagname = text.split("=", 1)[0]
                if _DATA_FLAG_LONG_RE.search(flagname) and not _HOST_FLAG_LONG_RE.search(flagname):
                    self.data_words.add(word.idx)
            if (  # ``-dVALUE``/``-d=VALUE``/``-AVALUE``/``-Fu=..``/``-H'..'`` : valeur collée au court
                len(text) > 2 and text[0] == "-" and text[1] != "-"
                and ("-" + text[1]) in _DATA_FLAG_SHORT
            ):
                self.data_words.add(word.idx)
            if cue:
                self.cue[word.idx] = cue
            if (
                text
                and text[0] not in "-+/~"
                and not word.occs
                and not _WHITESPACE_RE.search(text)
                and "=" not in text
                and not _is_port_range(text)
            ):
                literal.append(word)
        if literal and not local:
            self.cue[literal[0].idx] = self.cue.get(literal[0].idx, 0) | _CUE_FIRST
            self.cue[literal[-1].idx] = self.cue.get(literal[-1].idx, 0) | _CUE_LAST
        if args and not local and PLACEHOLDER_ANY_RE.fullmatch(args[0].text):
            self.cue[args[0].idx] = self.cue.get(args[0].idx, 0) | _CUE_FIRST  # ``ping CRED_001``

    def _code_words(self, name: str, args: list[_Word]) -> None:
        """Mots que le programme interprète comme du code : valeurs simples seules, et, pour un
        shell, du code à analyser comme commande."""
        code: list[_Word] = []
        shell_code = False
        if name in _SHELLS:
            shell_code = True
            for position, word in enumerate(args[:-1]):
                if _COMMAND_FLAG_RE.fullmatch(word.text):
                    code.append(args[position + 1])
        elif name == "eval":
            shell_code = True
            code = list(args)
        elif name in _REMOTE_SHELLS:
            shell_code = True
            code = [word for word in args if _CODE_LIKE_RE.search(word.text)]
        elif _INTERPRETER_RE.fullmatch(name):
            code = [word for word in args if _CODE_LIKE_RE.search(word.text)]
        for word in code:
            self._code_only.add(word.idx)
            for oi in word.occs:
                self.lx.occs[oi].ctx = "X"
            if shell_code and name != "eval":
                self._inner_texts.append(word.text)
            elif not shell_code:
                for literal in _QUOTED_LITERAL_RE.findall(word.text):
                    self._schemeless(literal, None)
        if name == "eval" and code:
            self._inner_texts.append(" ".join(word.text for word in code))

    # -- verdict sur un hôte ---------------------------------------------------------------------

    def _host_verdict(self, host: str, scheme: str = "") -> str:
        """``ok`` (dans le périmètre ou loopback), ``oos`` (placeholder d'hôte hors périmètre),
        ``data`` (placeholder qui n'est pas un hôte), ``neutral`` (placeholder inventé), ``bad``
        (tout le reste : littéral hors périmètre, illisible, construit)."""
        key = (host, scheme)
        cached = self._verdicts.get(key)
        if cached is None:
            cached = self._verdicts[key] = self._compute_verdict(host, scheme)
        return cached

    def _compute_verdict(self, host: str, scheme: str) -> str:
        if scheme == "file":
            return "ok"
        if not host:
            return "bad"
        if host.startswith("["):
            if _BRACKET_RE.fullmatch(host) is None:
                return "bad"
            return "ok" if self.scope.contains(host) else "bad"
        if _HOST_CHARS_RE.fullmatch(host) is None or len(host) > 4096:
            return "bad"
        matches = list(PLACEHOLDER_ANY_RE.finditer(host))
        if not matches:
            return "ok" if self.scope.contains(host) else "bad"
        if len(matches) == 1 and matches[0].span() == (0, len(host)):
            info = self.view.info(host)
            if not info.known:
                return "neutral"  # placeholder inventé : aucune machine ne porte ce nom
            if info.secret or info.category not in _HOST_CAPABLE or info.value is None:
                return "data"
            if host in self.scope.placeholders or self.scope.contains(_value_host(info.value)):
                return "ok"
            return "oos"
        pieces: list[str] = []
        cursor = 0
        for match in matches:  # ``www.DOMAIN_001`` : on compose le nom réel pour le comparer
            info = self.view.info(match.group())
            if not info.known or info.secret or info.category not in _HOST_CAPABLE or info.value is None:
                return "bad"
            pieces.append(host[cursor : match.start()])
            pieces.append(_value_host(info.value))
            cursor = match.end()
        pieces.append(host[cursor:])
        if self.scope.contains("".join(pieces)):
            return "ok"
        last = matches[-1]
        if last.end() == len(host) and (last.start() == 0 or host[last.start() - 1] == "."):
            return "oos"  # la zone est celle du placeholder, aucune racine littérale n'est choisie
        return "bad"

    # -- mots ----------------------------------------------------------------------------------

    def _map(
        self,
        word: _Word | None,
        offsets: list[int],
        start: int,
        end: int,
        part: str,
    ) -> None:
        """Associe ``part`` aux placeholders du mot dont l'offset est dans ``[start, end)``."""
        if word is None or start >= end:
            return
        index = bisect_left(offsets, start)
        while index < len(offsets) and offsets[index] < end:
            oi = word.occs[index]
            if part == "query":
                self.withhold[oi] = "URL query or fragment (exfiltration risk)"
            elif part == "port":
                self.withhold[oi] = "URL port position"
            elif part == "host" and self._host_is_data:
                pass  # hôte dans la valeur d'une option donnée (-d/-H/-F/-A/-T/-e) : donnée, pas cible
            elif oi not in self.withhold:
                self.part[oi] = part
            index += 1

    def _destination(
        self,
        text: str,
        word: _Word | None,
        offsets: list[int],
        start: int,
        end: int,
        scheme: str,
        *,
        data_is_bad: bool,
    ) -> None:
        """``text[start:end]`` est ``[user@]hôte[:port][/chemin][?query][#fragment]`` : on juge l'hôte."""
        body = text[start:end]
        auth_end = len(body)
        for char in "/?#":
            found = body.find(char)
            if found != -1 and found < auth_end:
                auth_end = found
        for glued in _PATH_PH_RE.finditer(body, 1, auth_end):  # ``HOST:8080PATH_001`` : chemin collé
            if body[glued.start() - 1] not in ":@":  # ``HOST:PATH_001`` serait un port
                auth_end = glued.start()
                break
        authority = body[:auth_end]
        at = authority.rfind("@")
        ambiguous = authority.count("@") > 1 or any(c in authority for c in "\\\x01$%")
        userinfo = authority[:at] if at >= 0 else ""
        hostport = authority[at + 1 :]
        split = hostport.find("]") + 1 if hostport.startswith("[") else hostport.find(":")
        host = hostport if split <= 0 else hostport[:split]
        verdict = "bad" if ambiguous else self._host_verdict(host, scheme)
        if verdict == "data" and not data_is_bad:
            return  # ``-pCRED_001`` : une donnée collée à une option, pas une destination
        if verdict in ("bad", "data"):
            self.tainted = True
            return
        if verdict == "oos":
            self.data_taint = True
        user_a = start
        host_a = start + len(userinfo) + (1 if at >= 0 else 0)
        port_a = host_a + len(host)
        path_a = start + auth_end
        rest = body[auth_end:]
        hash_at = rest.find("#")
        cut = len(rest) if hash_at == -1 else hash_at
        query_at = rest.find("?", 0, cut)
        query_a = path_a + (cut if query_at == -1 else query_at)
        fragment_a = path_a + cut
        self._map(word, offsets, user_a, user_a + len(userinfo), "userinfo")
        self._map(word, offsets, host_a, port_a, "host")
        self._map(word, offsets, port_a, path_a, "port")
        self._map(word, offsets, path_a, query_a, "path")
        self._map(word, offsets, query_a, end, "query")
        self._map(word, offsets, fragment_a, end, "query")

    def _urls(self, text: str, word: _Word | None, offsets: list[int]) -> None:
        for match in _SCHEME_RE.finditer(text):
            stop = _URL_END_RE.search(text, match.end())
            end = stop.start() if stop else len(text)
            self._destination(
                text, word, offsets, match.end(), end, match.group()[:-3].lower(), data_is_bad=True
            )
            if self.tainted:
                return

    def _schemeless(
        self, text: str, word: _Word | None, offsets: list[int] | None = None, cue: int = 0
    ) -> None:
        """Mot isolé qui a la forme ``[user@]hôte[:port][/chemin|?query|#fragment]``.

        Hôte de forme sûre (IP sous toute forme, domaine) : toujours une destination. Nom de
        fichier ambigu (``x.sh``) ou nom à une étiquette : seulement en position d'hôte (``cue``
        ou forme ``user@x``, ``x:80``, ``x:/chemin``, ``//x/partage``, ``PROTO:x:port``). Ce que
        le shell ou curl peut transformer en hôte (variable, substitution, accolades, joker) est lu
        sous ses formes possibles ; illisible ou construit : retenu."""
        text = _fold_width(text)
        base = 0
        glued_short = False
        if len(text) > 1 and text[0] in "-+":
            if text.startswith("--"):
                name, equals, _ = text.partition("=")
                if not equals:
                    return
                base = len(name) + 1
                if _HOST_FLAG_LONG_RE.search(name):
                    cue |= _CUE_FLAG
            else:
                if len(text) <= 2:
                    return
                base = 3 if text[2] == "=" else 2
                if text[:2] in _HOST_FLAG_GLUED:
                    cue |= _CUE_FLAG
                glued_short = True
        else:
            assigned = _ASSIGN_VALUE_RE.match(text)
            if assigned:
                base = assigned.end()
        core = text[base:].removeprefix("@")  # ``dig @serveur``
        base = len(text) - len(core)
        if not core or "://" in core or _WHITESPACE_RE.search(core):
            return
        literal_path = core[0] in "/~" or core.startswith(("./", "../"))
        if ("$" in core or "\x01" in core) and not literal_path:
            self.tainted = True  # destination construite (``$T/x``, ``${T}/x``, ``$'\x65vil'``)
            return
        if "{" in core and "}" in core:  # ``evil.{ninja,com}``, ``{8.8.8.8,x}`` : chaque développement
            expansions = _brace_expansions(core)
            if expansions is None:
                self.tainted = True
                return
            for expansion in expansions:
                if expansion != core:
                    self._schemeless(expansion, None, None, cue)
            return
        if any(char in core for char in "*?["):  # ``ev?l.ninja`` : le joker peut devenir n'importe quoi
            plain = _GLOB_RE.sub("x", core)
            if plain != core:
                self._schemeless(plain, None, None, cue)
                if self.tainted:
                    return
        if core.startswith("//") and not core.startswith("///"):  # UNC ``//hôte/partage``
            base += 2
            core = core[2:]
            cue |= _CUE_FLAG
            literal_path = False
        if literal_path:
            option = _SLASH_OPTION_RE.fullmatch(core)  # ``/v:hôte``
            if option is None:
                return
            base += option.start(2)
            core = option[2]
            if option[1].lower() in ("v", "h") or _HOST_FLAG_LONG_RE.search(option[1]):
                cue |= _CUE_FLAG  # ``/v:évil`` : le nom de l'option désigne un hôte
        candidates = [(base, core, len(text))]
        proto = _PROTO_RE.match(core)
        if proto is not None:  # ``TCP:évil:4444,opts`` : l'hôte suit le protocole, les options après la virgule
            head = core[proto.end() :].split(",", 1)[0]
            if head and not _is_port_range(head):
                start = base + proto.end()
                candidates.append((start, head, start + len(head)))
        for start, candidate, stop in candidates:
            self._judge(text, word, offsets, start, candidate, cue, glued_short, stop)
            if self.tainted:
                return

    def _judge(
        self,
        text: str,
        word: _Word | None,
        offsets: list[int] | None,
        base: int,
        core: str,
        cue: int,
        glued_short: bool,
        stop: int,
    ) -> None:
        """``core`` (= ``text[base:stop]``) est-il un hôte ? Et sinon, que contient-il ?"""
        if core.upper() in _NON_HOST_WORDS:
            return
        if _is_port_range(core):
            return
        if core.count(":") >= 2 and "[" not in core:  # IPv6 nue : le motif d'autorité la lirait en host:port
            address = _parse_address(core)
            if address is not None:
                if not self.scope.contains(core):
                    self.tainted = True
                return
            if "@" not in core:
                # ``host:port:host:port`` (``--resolve``, ``--connect-to``, ``-L``, chaîne proxy SOCKS) :
                # le motif d'autorité ne juge que le premier champ ; chaque champ hôte doit l'être aussi.
                for part in core.split(":"):
                    if part and not _is_port_range(part):
                        if PLACEHOLDER_ANY_RE.fullmatch(part):
                            info = self.view.info(part)
                            if info.known and (info.secret or info.category not in _HOST_CAPABLE):
                                self.tainted = True  # secret/donnée en champ d'autorité : jamais une cible
                                return
                        self._schemeless(part, None, None, cue)
                    if self.tainted:
                        return
                return
        match = _AUTHORITY_RE.fullmatch(core)
        if match is None:
            tokens = [token for token in _TOKEN_SPLIT_RE.split(core) if token and token != core]
            if len(tokens) > _MAX_TOKENS:
                self.tainted = True
                return
            for token in tokens:  # ``{"host":"evil.ninja"}``, ``url(evil.ninja)`` : les mots qu'il contient
                self._schemeless(token, None, None, 0)
                if self.tainted:
                    return
            if ":" in core and not (cue & _CUE_PORT and ":" not in core.strip(":")):
                for field in core.split(":"):  # ``::hôte:80``, ``a:80:b:80`` (--connect-to, --resolve)
                    if field and not _is_port_range(field):
                        self._schemeless(field, None, None, cue)
                return
            if cue & (_CUE_PORT | _CUE_FLAG):
                self.tainted = True  # illisible en position d'hôte : pas de confiance par défaut
            return
        host, userinfo, port = match["host"], match["ui"], match["port"]
        rest = match["rest"] or ""
        form = bool(userinfo) or bool(
            port
            and (
                port[1:].isdigit()
                or (port == ":" and rest.startswith("/"))  # ``hôte:/chemin`` (scp)
                or port[1:2] in ("~", ".")
            )
        )
        if PLACEHOLDER_ANY_RE.search(host):
            literal = PLACEHOLDER_ANY_RE.sub("", host).strip(".")  # ``PH.evil.ninja`` : étiquettes en clair
            whole = PLACEHOLDER_ANY_RE.fullmatch(host) is not None
            named = self.view.info(host) if whole else None
            host_like = bool(literal) or form or bool(
                named
                and named.known
                and (named.secret or named.category in _HOST_CAPABLE)
                and cue & ~_CUE_LAST  # un secret en position d'hôte (``ping CRED_001``) : fuite DNS
            )
        else:
            kind = _host_class(host)
            if kind in ("ip", "domain"):
                host_like = True
            elif kind == "ambiguous":
                host_like = form or bool(rest) or bool(cue)
            elif kind == "file":
                host_like = form
            elif kind == "single":
                host_like = form or bool(cue & (_CUE_PORT | _CUE_FLAG))
            else:
                host_like = False
            if glued_short and kind == "single" and not (form or cue & _CUE_FLAG):
                host_like = False  # ``-sSL`` : un paquet d'options
        if host_like:
            self._destination(text, word, offsets or [], base, stop, "", data_is_bad=True)
            return
        if word is None or offsets is None or not rest:
            return
        info = self.view.info(host) if PLACEHOLDER_ANY_RE.fullmatch(host) else None
        if not (info and info.known and info.category in _HOST_CAPABLE):
            return
        marks = [rest.find(char) for char in "?#"]
        marks = [m for m in marks if m != -1]
        if marks:
            self._map(word, offsets, base + match.start("rest") + min(marks), stop, "query")

    def _word(self, word: _Word) -> None:
        text = word.text
        offsets = [self.lx.occs[oi].offset for oi in word.occs] if word.occs else []
        self._host_is_data = word.idx in self.data_words
        mapped = word if (self.outer and word.occs) else None
        if "://" in text:
            self._urls(text, mapped, offsets)
        if self.tainted:
            return
        if "/dev/" in text:
            for hit in _DEVTCP_RE.finditer(text):
                verdict = self._host_verdict(hit.group(1))
                if verdict in ("bad", "data"):
                    self.tainted = True
                    return
                if verdict == "oos":
                    self.data_taint = True
        text = _fold_width(text)  # même longueur : les offsets restent valables
        if _WHITESPACE_RE.search(text):
            if word.idx not in self._code_only:  # en-tête, corps, chaîne : on lit les mots qu'elle contient
                for token in re.split(r"[\s\"'`;&|(){}<>,=]+", text):
                    if token:
                        self._loose(token)
            return
        cue = self.cue.get(word.idx, 0)
        if (
            cue
            or text[:1].isdigit()
            or any(c in text for c in ".:?#@$\x01{*[")
            or text.startswith("//")
            or (len(text) > 2 and text[0] in "-+")
        ):
            self._schemeless(text, mapped, offsets, cue)

    def run(self) -> None:
        self._statements()
        for word in self.lx.words:
            if self.tainted:
                return
            self._word(word)
        for text, strict in [(t, False) for t in self.lx.code_texts] + [
            (t, True) for t in self._inner_texts
        ]:
            if self.tainted or self.complex:
                return
            self._inner(text, strict=strict)

    def _inner(self, text: str, *, strict: bool) -> None:
        """Code contenu dans la commande (``bash -c``, heredoc...) : sa destination compte aussi."""
        if self.depth >= _MAX_INNER_DEPTH or self.budget[0] < len(text):
            self.complex = True
            return
        self.budget[0] -= len(text)
        inner = _Lexer(text)
        inner.run()
        if inner.failed is not None:
            if strict:
                self.complex = True
                return
            for token in re.split(r"[\s\"'`;&|(){}<>,]+", text):  # corps de heredoc : texte libre
                if token:
                    self._loose(token)
            return
        scanner = _Scanner(
            inner, self.view, self.scope, outer=False, depth=self.depth + 1, budget=self.budget
        )
        scanner.run()
        self.tainted = self.tainted or scanner.tainted
        self.data_taint = self.data_taint or scanner.data_taint
        self.complex = self.complex or scanner.complex

    def _loose(self, token: str) -> None:
        if "://" in token:
            self._urls(token, None, [])
        if "." in token or ":" in token:
            self._schemeless(token, None)

    # -- questions sur une occurrence ------------------------------------------------------------

    def print_only(self, occ: _Occ) -> bool:
        word = self.lx.words[occ.word]
        mark = self.print_from.get(word.stmt)
        return mark is not None and (word.idx, occ.offset) >= mark

    def command_name(self, occ: _Occ) -> bool:
        word = self.lx.words[occ.word]
        return occ.offset == 0 and self.exec_word.get(word.stmt) == word.idx


# =================================================================================================
# Passerelle
# =================================================================================================


def _quote(value: str, ctx: str, part: str | None) -> str:
    """``value`` écrite pour tenir en un seul morceau littéral dans son contexte de citation."""
    if part == "userinfo":
        value = value.replace("@", "%40")  # un ``@`` de plus déplacerait l'hôte pour certains parseurs
    if ctx == "S":
        return value.replace("'", "'\\''")
    if ctx == "D":
        return re.sub(r'([\\"$`])', r"\\\1", value)
    return shlex.quote(value) if value else "''"


_R_UNPARSEABLE = "command cannot be analysed with certainty"
_R_TAINT = "command contacts a third-party destination (exfiltration risk)"
_R_SCOPE = "the command names a host outside scope: only a destination host is restored"
_R_COMMENT = "inside a comment"
_R_VARREF = "shell variable reference ($PH)"
_R_STDIN = "secret in heredoc/here-string"
_R_PRINT = "secret in a command that only prints it"
_R_COMMAND_NAME = "command-name position"
_R_COMPLEX = "context needs quoting that cannot be guaranteed (code string, substitution, heredoc)"
_R_OPTION = "value starting with '-' at the start of an argument (option injection)"
_R_NUL = "value cannot be passed in a command line"
_R_HOST = "not a valid host value for a URL host"
_R_URL_VALUE = "value would change the URL structure"
_R_HOST_KIND = "placeholder category cannot be a URL host"


class CommandGateway:
    """Réhydrate au bord d'exécution, re-tokenise la sortie, retient ce qui serait exfiltré."""

    def __init__(self, policy: GatewayPolicy = GatewayPolicy.DEGRADE) -> None:
        self.policy = GatewayPolicy(policy)

    def process_command(
        self, command: str, vault: PrivacyVault, scope: Iterable[str] | None = None
    ) -> GatewayResult:
        """Commande à exécuter : placeholders réhydratés aux positions sûres, les autres laissés tels
        quels. Ne bloque jamais en ``DEGRADE`` (``BLOCK`` : voir ``GatewayPolicy``).

        ``scope`` : le périmètre de la campagne (placeholders, hôtes, domaines, IP ou CIDR). Une valeur
        n'est restituée vers une destination réseau que si cette destination est dans ``scope`` ou
        est le loopback ; sans ``scope``, seul le loopback est de confiance. Un hôte enregistré par le
        tokeniseur n'est pas pour autant dans le périmètre."""
        result = GatewayResult(command)
        if not PLACEHOLDER_ANY_RE.search(command):
            return result
        view = _VaultView(vault)
        lexer = _Lexer(command)
        lexer.run()
        withheld: dict[str, None] = {}
        notes: dict[str, None] = {}
        rehydrated: dict[str, None] = {}
        replacements: list[tuple[int, int, str]] = []

        def hold(placeholder: str, reason: str) -> None:
            withheld[placeholder] = None
            notes[f"{placeholder}: left tokenized - {reason}"] = None

        if vault.is_expired():
            for match in PLACEHOLDER_ANY_RE.finditer(command):
                hold(match.group(), "vault expired or purged")
        elif lexer.failed is not None:
            for match in PLACEHOLDER_ANY_RE.finditer(command):
                hold(match.group(), f"{_R_UNPARSEABLE} ({lexer.failed})")
        else:
            scope_set = _Scope(scope, view)
            scanner = _Scanner(
                lexer, view, scope_set, outer=True, depth=0, budget=[4 * len(command) + 10_000]
            )
            scanner.run()
            trust: dict[str, bool] = {}

            def is_host_token(info: _PhInfo) -> bool:
                return (
                    info.known
                    and not info.secret
                    and info.category in _HOST_CAPABLE
                    and info.value is not None
                )

            def trusted(placeholder: str, info: _PhInfo) -> bool:
                if placeholder not in trust:
                    trust[placeholder] = placeholder in scope_set.placeholders or scope_set.contains(
                        _value_host(info.value or "")
                    )
                return trust[placeholder]

            # Invariant : si un seul jeton d'hôte de la commande (placeholder d'hôte, mot, IP...) est
            # hors périmètre, aucune valeur n'est restituée, quel que soit l'outil.
            for occ in lexer.occs:
                if occ.kind in ("comment", "varref"):
                    continue
                token = view.info(occ.ph)
                if is_host_token(token) and not trusted(occ.ph, token):
                    scanner.data_taint = True
                    break
            braced: dict[int, bool] = {}
            for oi, occ in enumerate(lexer.occs):
                info = view.info(occ.ph)
                if not info.known:
                    notes[f"{occ.ph}: unknown to the vault - left as is"] = None
                    continue
                reason: str | None = None
                if scanner.complex:
                    reason = _R_UNPARSEABLE
                elif scanner.tainted:
                    reason = _R_TAINT
                elif scanner.data_taint and (
                    not is_host_token(info) or scanner.part.get(oi) != "host"
                ):
                    # un hôte non fiable : seul un hôte DESTINATION (partie hôte d'une URL ou d'une
                    # autorité, cible en position d'hôte) passe ; en donnée il part chez l'inconnu
                    reason = _R_SCOPE
                elif occ.kind == "comment":
                    reason = _R_COMMENT
                elif occ.kind == "varref":
                    reason = _R_VARREF
                elif oi in scanner.withhold:
                    reason = scanner.withhold[oi]
                elif info.secret and occ.kind in ("heredoc", "herestring"):
                    reason = _R_STDIN
                elif info.secret and scanner.print_only(occ):
                    reason = _R_PRINT
                value: str | None = None
                if reason is None:
                    value = view.secret_value(occ.ph) if info.secret else info.value
                    word = lexer.words[occ.word] if occ.word >= 0 else None
                    if word is not None and word.idx not in braced:
                        braced[word.idx] = "{" in word.text and "}" in word.text
                    reason = self._value_reason(
                        oi, occ, value, info, scanner, word, braced.get(occ.word, False)
                    )
                if reason is not None or value is None:
                    hold(occ.ph, reason or _R_NUL)
                    continue
                replacements.append((occ.start, occ.end, _quote(value, occ.ctx, scanner.part.get(oi))))
                rehydrated[occ.ph] = None
        if replacements:
            pieces: list[str] = []
            cursor = 0
            for start, end, text in sorted(replacements):
                pieces.append(command[cursor:start])
                pieces.append(text)
                cursor = end
            pieces.append(command[cursor:])
            result.command = "".join(pieces)
        result.rehydrated = list(rehydrated)
        result.withheld = list(withheld)
        result.notes = list(notes)
        if self.policy is GatewayPolicy.BLOCK and withheld:
            result.blocked = True
            result.command = command
            result.rehydrated = []
            result.notes.append("blocked by policy: command left fully tokenized")
        return result

    @staticmethod
    def _value_reason(
        oi: int,
        occ: _Occ,
        value: str | None,
        info: _PhInfo,
        scanner: _Scanner,
        word: _Word | None,
        braced: bool,
    ) -> str | None:
        """Raison de ne pas poser ``value`` ici (``None`` : on peut)."""
        if value is None or "\x00" in value:
            return _R_NUL
        if braced and word is not None and "$" in word.text:
            return _R_VARREF  # ``$VAR{PH,x}`` : l'expansion d'accolades prolonge le nom de variable
        if (occ.ctx == "X" or braced) and _PLAIN_RE.fullmatch(value) is None:
            return _R_COMPLEX
        if word is not None:
            if occ.offset == 0 and value.startswith("-") and word.redir is None:
                return _R_OPTION
            if scanner.command_name(occ) and not value.startswith("/"):
                return _R_COMMAND_NAME
        part = scanner.part.get(oi)
        if part == "host":
            if info.category not in _HOST_CAPABLE:
                return _R_HOST_KIND
            if info.category is not Category.URL and _HOST_VALUE_RE.fullmatch(value) is None:
                return _R_HOST
        elif part == "userinfo":
            if _UNSAFE_URL_VALUE_RE.search(value):
                return _R_URL_VALUE
        elif part == "path":
            if _UNSAFE_PATH_VALUE_RE.search(value):
                return _R_URL_VALUE
            glued = word is not None and occ.offset > 0 and word.text[occ.offset - 1] == "/"
            if info.category is Category.PATH and not (value.startswith("/") or glued):
                return _R_URL_VALUE
        return None

    def sanitize_output(self, output: str, vault: PrivacyVault) -> str:
        """Texte sûr pour le modèle : ANSI neutralisé, toute valeur réelle remplacée.

        Ordre : bruit de terminal ; secrets enregistrés (avant toute tokenisation, pour qu'aucun
        jeton non secret ne porte un secret) ; détecteurs du tokeniseur (les valeurs nouvelles sont
        enregistrées) ; valeurs enregistrées restantes. ``RuntimeError`` si le vault est expiré ou
        purgé : sans lui on ne sait pas quoi masquer, on ne renvoie rien en clair."""
        if vault.is_expired():
            raise RuntimeError("vault expiré ou purgé : sortie non assainissable (fail-closed)")
        text = _strip_terminal_noise(output)
        all_entries, secret_entries = _registered_entries(vault)

        def known(placeholder: str) -> bool:
            return vault.category_of(placeholder) is not None

        everything = _Scrubber(all_entries, known)
        text = _scrub_encoded(text, everything)
        text = _Scrubber(secret_entries, known).scrub(text)
        text = everything.scrub(text, wrapped_only=True)
        text = tokenize(text, vault)
        return everything.scrub(text)
