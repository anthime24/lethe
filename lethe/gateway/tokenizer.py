# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tokeniseur : détecte les valeurs sensibles d'un texte, les remplace par des placeholders.

Détection automatique (``detect`` / ``tokenize``) : URL, e-mail, IPv4, IPv6, domaine, chemin.
``USER``, ``CRED`` et ``HOST_INTERNAL`` ne se devinent pas à la forme de la valeur : ils ne sont
jamais auto-détectés et ne passent dans le vault que par un enregistrement explicite
(``register_credentials`` pour ``USER``/``CRED``). Seule exception, parce que la syntaxe est
explicite : l'identité d'une URL ``scheme://user:pass@host`` (voir plus bas).

Ordre d'appel recommandé : ``register_credentials`` d'abord (``user:pass`` nu, options
``--password``...), puis ``tokenize``. Pour les URL à identité l'ordre est indifférent, ``tokenize``
produit le même résultat ; pour un ``user:pass`` nu, ``tokenize`` seul le laisse en clair.

Principes :

* Les détecteurs tournent sur le texte ; en cas de chevauchement, le match qui commence le plus
  tôt gagne, et à début égal le plus spécifique (ordre ``_FINDERS``). Un chemin qui contient une
  IP est donc tokenisé d'un bloc ; une URL qui contient un chemin aussi. Ce qui reste des matchs
  perdants (``10.0.0.5.corp.local`` : l'IP gagne, ``.corp.local`` reste) n'est jamais laissé en
  clair : les intervalles non couverts sont re-scannés jusqu'à stabilité.
* Une URL à identité ``scheme://user:pass@host/...`` n'est jamais rangée d'un bloc dans un jeton
  URL réhydratable (le mot de passe y échapperait à la garde ``CRED``) : le mot de passe devient
  ``CRED`` (secret), l'utilisateur ``USER``, et tout ce qui suit le ``@`` (autorité, chemin,
  requête, fragment) devient UN jeton ``URL`` non secret : ``http://USER_001:CRED_001@URL_001``.
  Rien de ce qui suit le ``@`` n'est visible, pas plus que pour une URL sans identité. Même forme
  si ``register_credentials`` est passé avant (identité déjà en placeholders). Une identité
  imbriquée dans la requête d'une autre URL est découpée de la même façon.
* Un placeholder déjà présent n'est jamais réécrit ni absorbé dans une valeur plus large : les
  détecteurs ne scannent que les intervalles entre placeholders (en voyant le contexte autour).
  ``tokenize`` est donc idempotent et se compose avec ``register_credentials``.
* En cas de doute on tokenise (fail-closed) : une fausse détection coûte de la lisibilité mais la
  valeur reste réhydratable au bord d'exécution ; un oubli est une fuite.
"""

import ipaddress
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import NamedTuple

from lethe.gateway.vault import Category, PrivacyVault

__all__ = [
    "PLACEHOLDER_ANY_RE",
    "PLACEHOLDER_RE",
    "Detection",
    "detect",
    "find_placeholders",
    "register_credentials",
    "tokenize",
]

# --- Placeholders ----------------------------------------------------------------------------

# Préfixes les plus longs d'abord pour qu'aucun ne masque un autre dans l'alternation.
_PREFIXES = "|".join(sorted((c.value for c in Category), key=len, reverse=True))
# Placeholder isolé (frontière de mot des deux côtés) : ``-pCRED_001`` n'en est pas un.
PLACEHOLDER_RE = re.compile(rf"\b(?:{_PREFIXES})_\d{{3,}}\b")
# Placeholder partout où il apparaît, y compris collé à un flag (``-pCRED_001``) ou à un mot :
# sans frontière à gauche, ni à droite. À préférer pour tout contrôle de fuite.
PLACEHOLDER_ANY_RE = re.compile(rf"(?:{_PREFIXES})_\d{{3,}}")


def find_placeholders(text: str) -> list[str]:
    """Placeholders présents dans ``text`` (collés ou non), dans l'ordre, doublons conservés."""
    return PLACEHOLDER_ANY_RE.findall(text)


# --- Détecteurs ------------------------------------------------------------------------------

# Un finder produit des triplets (début, fin, catégorie) pour les matchs de ``text[pos:endpos]``.
# Les regex voient le texte entier (pos/endpos ne tronquent pas les lookbehind), ce qui garde les
# gardes d'adjacence valables aux bords d'un intervalle voisin d'un placeholder.
_Finder = Callable[[str, int, int], Iterator[tuple[int, int, Category]]]

# Étiquette DNS ; le « _ » est admis (enregistrements SRV ``_ldap._tcp``, noms Docker/AD).
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
# Au plus 127 étiquettes (limite DNS) suivies d'un point : borne le backtracking, qui sinon
# devient quadratique sur une longue suite ``a.a.a.a...``.
_LABELS = rf"(?:{_LABEL}\.){{1,127}}"
_TLD = r"[A-Za-z]{2,63}"
# Une valeur peut être collée à un flag court (``mysql -hdb.corp.local``, ``gcc -I/usr/include``) :
# ce lookbehind autorise le début d'un match juste derrière ``-x`` (``-x`` en début de token).
_AFTER_SHORT_FLAG = r"(?<=(?<!\S)-[A-Za-z])"

_URL_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9+.-])|{_AFTER_SHORT_FLAG})[A-Za-z][A-Za-z0-9+.-]*://"
    r"[^\s<>\"'`]*[^\s<>\"'`.,;:!?)\]}]"  # la ponctuation finale reste hors de l'URL
)
# ``://user:pass@`` : le mot de passe peut contenir ``@`` ; le dernier ``@`` de l'autorité (avant
# ``/``, ``?`` ou ``#``) sépare l'identité de l'hôte. Pas d'exigence sur l'hôte (``://u:p@/x``) ni
# sur l'utilisateur (``redis://:pass@cache``, utilisateur vide) : un mot de passe ne doit jamais
# rester dans un jeton URL non secret, même pour une URL bancale.
_URL_USERINFO_RE = re.compile(r"://(?P<user>[^\s/?#@:]*):(?P<pw>[^\s/?#]+)@")
_EMAIL_RE = re.compile(
    rf"(?:(?<![\w.%+-])|{_AFTER_SHORT_FLAG})[A-Za-z0-9_][A-Za-z0-9._%+-]*@{_LABELS}{_TLD}(?!\w)"
)
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
# Suite maximale de caractères hexa/``:``/``.`` contenant au moins deux ``:`` ; la validation
# réelle (et les gardes d'adjacence) se fait dans ``_find_ipv6``. Le lookbehind ne laisse que le
# début d'une suite, ce qui garde le lookahead linéaire.
_IPV6_RUN_RE = re.compile(
    r"(?<![0-9A-Fa-f:.])(?=[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:)"
    r"(?P<addr>[0-9A-Fa-f:.]+)(?P<zone>%[0-9A-Za-z_-]+)?"
)
_DOMAIN_RE = re.compile(rf"(?:(?<![\w-])|{_AFTER_SHORT_FLAG}){_LABELS}(?P<tld>{_TLD})(?!\w)")
# Suffixes de fichiers courants qui ne sont pas des TLD : ``config.php`` n'est pas un domaine.
# Les suffixes qui sont aussi des TLD (``.py``, ``.sh``, ``.pl``, ``.md``, ``.so``...) restent
# volontairement détectés comme domaines : en cas de doute on tokenise.
_FILE_EXTENSIONS = frozenset(
    "txt log conf cfg ini json jsonl xml yaml yml toml csv tsv html htm xhtml css js jsx ts tsx "
    "php phtml asp aspx jsp jspx cgi sql db sqlite bak old orig tmp swp out err pcap pcapng cap "
    "pdf doc docx xls xlsx ppt pptx jpg jpeg png gif svg ico bmp exe dll bin elf lib obj class "
    "jar war ear gz tgz xz tar rar go rb bat cmd vbs lua tcl ldif pem crt cer csr pfx ovpn env "
    "lock whl egg pyc pyo rst adoc ipynb".split()
)
# Segment de chemin : suite de caractères de nom, points internes admis (``auth.log``, ``.ssh``).
_PATH_SEG = r"\.*[\w@%+=~-]+(?:\.+[\w@%+=~-]+)*"
_WIN_SEG = r"[^\\/:*?\"<>|\s()\[\]{},;']+"
# POSIX : ``~/...`` ou absolu à au moins deux segments (``/etc/passwd`` mais pas ``/admin``, trop
# fréquent dans les sorties de recon web). Début de chemin : pas collé à un mot, un point ou un
# slash (``TCP/IP``, ``2026/11/12``, ``./rel``, ``//cdn``), sauf derrière un flag court.
_POSIX_PATH = (
    rf"(?:(?<![\w./])|{_AFTER_SHORT_FLAG})(?:~(?:/{_PATH_SEG})+|(?:/{_PATH_SEG}){{2,}})/?"
)
# Windows : lecteur + segments séparés par ``\`` (``C:\Users\bob\x.txt``).
_WIN_PATH = rf"(?:(?<![\w\\])|{_AFTER_SHORT_FLAG})[A-Za-z]:\\{_WIN_SEG}(?:\\{_WIN_SEG})*\\?"
_PATH_RE = re.compile(f"{_POSIX_PATH}|{_WIN_PATH}")


def _regex_finder(
    pattern: re.Pattern[str],
    category: Category,
    reject: Callable[[re.Match[str]], bool] | None = None,
) -> _Finder:
    def finder(text: str, pos: int, endpos: int) -> Iterator[tuple[int, int, Category]]:
        for match in pattern.finditer(text, pos, endpos):
            if reject is None or not reject(match):
                yield match.start(), match.end(), category

    return finder


def _split_around_identities(
    text: str, start: int, end: int, search_from: int
) -> Iterator[tuple[int, int, Category]]:
    """Découpe ``text[start:end]`` (corps d'URL) autour de ses identités ``://user:pass@``.

    Les identités se cherchent depuis ``search_from`` (le ``://`` du ``scheme://`` visible précède
    ``start``). L'utilisateur sort en ``USER``, le mot de passe en ``CRED`` (secret), et chaque
    morceau de texte entre deux identités, puis après la dernière, en UN jeton ``URL`` : rien de ce
    qui suit un ``@`` d'identité ne reste en clair, et aucun jeton URL ne contient un mot de passe.
    """
    cursor = start
    for identity in _URL_USERINFO_RE.finditer(text, search_from, end):
        if identity.start("user") > cursor:  # identité imbriquée : ce qui la précède
            yield cursor, identity.start("user"), Category.URL
        if identity.end("user") > identity.start("user"):  # ``redis://:pass@h`` : pas d'utilisateur
            yield identity.start("user"), identity.end("user"), Category.USER
        yield identity.start("pw"), identity.end("pw"), Category.CRED
        cursor = identity.end()
    if end > cursor:
        yield cursor, end, Category.URL


def _find_urls(text: str, pos: int, endpos: int) -> Iterator[tuple[int, int, Category]]:
    for match in _URL_RE.finditer(text, pos, endpos):
        if _URL_USERINFO_RE.search(text, match.start(), match.end()) is None:
            yield match.start(), match.end(), Category.URL
            continue
        # Après le ``scheme://`` de l'URL (qui reste visible) : voir ``_split_around_identities``.
        scheme_end = text.index("://", match.start())
        yield from _split_around_identities(text, scheme_end + 3, match.end(), scheme_end)


# ``scheme://user:CRED_001@reste`` : identité déjà en placeholders (``register_credentials`` est
# passé avant). Les gaps ne voient pas à travers les placeholders, donc ce cas est traité à part :
# le reste après le ``@`` devient lui aussi un jeton URL, comme pour une identité en clair.
_PLACEHOLDER_IDENTITY_RE = re.compile(
    rf"(?<=[A-Za-z0-9+.-])://(?P<user>[^\s/?#@:]*):(?:{_PREFIXES})_\d{{3,}}@"
    r"(?P<rest>[^\s<>\"'`]*[^\s<>\"'`.,;:!?)\]}])"
)


def _remainder_pieces(text: str, start: int, end: int) -> Iterator[tuple[int, int, Category]]:
    """Jeton(s) URL d'un morceau de reste d'URL sans placeholder.

    Rien s'il n'a ni lettre ni chiffre (``/`` ou ``:`` entre deux placeholders : aucune
    information, inutile d'en faire un jeton)."""
    if start < end and re.search(r"\w", text[start:end]):
        yield from _split_around_identities(text, start, end, start)


def _placeholder_identity_remainders(text: str) -> list[tuple[int, int, Category]]:
    found: list[tuple[int, int, Category]] = []
    for match in _PLACEHOLDER_IDENTITY_RE.finditer(text):
        user = match["user"]
        if user and PLACEHOLDER_ANY_RE.search(user) is None:  # utilisateur en clair
            found.append((match.start("user"), match.end("user"), Category.USER))
        # Le reste peut déjà contenir des placeholders, posés par ``register_credentials`` quand
        # la valeur d'une identité reparaît dans l'URL (``db`` hôte et mot de passe, nom de base
        # égal à l'utilisateur...). Les placeholders restent ; chaque morceau en clair entre eux
        # devient un jeton URL, pour que rien après le ``@`` ne reste visible.
        rest_start, rest_end = match.span("rest")
        cursor = rest_start
        for placeholder in PLACEHOLDER_ANY_RE.finditer(text, rest_start, rest_end):
            found.extend(_remainder_pieces(text, cursor, placeholder.start()))
            cursor = placeholder.end()
        found.extend(_remainder_pieces(text, cursor, rest_end))
    return found


def _ip_category(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Category:
    """``IP_PUBLIC`` si l'adresse est globale, sinon ``IP_PRIVATE`` (privée, loopback, lien-local,
    CGNAT, documentation...). Une IPv4-mappée se classe selon l'IPv4 qu'elle porte."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return Category.IP_PUBLIC if address.is_global else Category.IP_PRIVATE


def _find_ipv4(text: str, pos: int, endpos: int) -> Iterator[tuple[int, int, Category]]:
    for match in _IPV4_RE.finditer(text, pos, endpos):
        octets = [int(part) for part in match.group().split(".")]
        if max(octets) <= 255:
            address = ipaddress.IPv4Address(".".join(map(str, octets)))
            yield match.start(), match.end(), _ip_category(address)


# Plus longue forme textuelle d'une IPv6 : 45 caractères (``::ffff:`` + IPv4 pleine) ; au-delà on
# ne tente même pas de parser (évite un coût quadratique sur une longue suite de ``:``).
_IPV6_MAX_LEN = 45


def _parse_ipv6(candidate: str) -> ipaddress.IPv6Address | None:
    # Au moins deux ``:`` et un chiffre hexa : écarte ``::`` seul (opérateur de portée) et les
    # chaînes à un seul ``:`` (``host:22``, ``3:1``).
    if len(candidate) > _IPV6_MAX_LEN or candidate.count(":") < 2:
        return None
    if not re.search(r"[0-9A-Fa-f]", candidate):
        return None
    try:
        return ipaddress.IPv6Address(candidate)
    except ValueError:
        return None


def _is_identifier_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _after_short_flag(text: str, index: int) -> bool:
    """Vrai si ``text[index]`` suit directement un flag court ``-x`` en début de token."""
    if index < 2 or text[index - 2] != "-" or not text[index - 1].isalpha():
        return False
    return index == 2 or text[index - 3].isspace()


def _ipv6_candidate(
    text: str, start: int, addr: str, zone: str
) -> tuple[int, int, Category] | None:
    """(début, fin, catégorie) si ``addr`` (suivi de ``zone``) est une adresse IPv6 en ``start``."""
    address = _parse_ipv6(addr)
    # Ponctuation finale collée à l'adresse (``fe80::1.``, ``fe80::1:``) : on la rend au texte
    # (au plus 3 retraits).
    for _ in range(3):
        if address is not None or not addr or addr[-1] not in ".:" or zone:
            break
        addr = addr[:-1]
        address = _parse_ipv6(addr)
    if address is None:
        return None
    end = start + len(addr) + len(zone)
    if end < len(text) and _is_identifier_char(text[end]):
        return None  # ``::vector`` : l'adresse se prolonge dans un identifiant
    return start, end, _ip_category(address)


def _find_ipv6(text: str, pos: int, endpos: int) -> Iterator[tuple[int, int, Category]]:
    for match in _IPV6_RUN_RE.finditer(text, pos, endpos):
        start = match.start("addr")
        addr = match.group("addr")
        zone = match.group("zone") or ""
        glued = start > 0 and _is_identifier_char(text[start - 1])
        glued = glued and not _after_short_flag(text, start)
        # La suite peut commencer par autre chose que l'adresse : une étiquette hexa collée à un
        # identifiant (``ip6:2001:db8::1``, ``eth0:fe80::1``, ``x:::1``) ou un ``:`` séparateur
        # (``addr:fe80::1``). Essai 1 : la suite entière, sauf si elle est collée à un identifiant
        # (``std::vector``) ou commence par un ``:`` isolé. Essai 2 : ce qui suit le premier ``:``
        # (``Foo::bar`` donne ``:bar`` : invalide, donc écarté). Sans ``::``, pas d'essai 2 hors
        # collage : ``1:2:3:4:5:6:7:8:9`` n'est pas ``2:3:4:5:6:7:8:9`` précédé de ``1:``.
        attempts: list[tuple[int, str]] = []
        if not glued and not (addr.startswith(":") and not addr.startswith("::")):
            attempts.append((start, addr))
        cut = addr.find(":")
        if cut != -1 and (glued or addr.startswith(":") or "::" in addr):
            attempts.append((start + cut + 1, addr[cut + 1 :]))
        for attempt_start, attempt_addr in attempts:
            found = _ipv6_candidate(text, attempt_start, attempt_addr, zone)
            if found is not None:
                yield found
                break


# Du plus spécifique au moins spécifique : l'ordre départage deux matchs de même début.
_FINDERS: tuple[_Finder, ...] = (
    _find_urls,
    _regex_finder(_EMAIL_RE, Category.EMAIL),
    _find_ipv4,
    _find_ipv6,
    _regex_finder(
        _DOMAIN_RE, Category.DOMAIN, reject=lambda m: m.group("tld").lower() in _FILE_EXTENSIONS
    ),
    _regex_finder(_PATH_RE, Category.PATH),
)


@dataclass(frozen=True, slots=True)
class Detection:
    """Valeur sensible repérée dans un texte : ``text[start:end] == value``."""

    start: int
    end: int
    category: Category
    value: str


_MASK = "\x00"  # remplace les valeurs déjà détectées : une frontière, ni mot ni ponctuation


def _gaps(length: int, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Intervalles de ``[0, length)`` non couverts par ``spans``."""
    gaps: list[tuple[int, int]] = []
    cursor = 0
    for start, end in sorted(spans):
        if start > cursor:
            gaps.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < length:
        gaps.append((cursor, length))
    return gaps


# Chemin collé derrière un hôte, avec ou sans port (``corp.local/etc/passwd``,
# ``10.0.0.5:8080/srv/x``) : ``_PATH_RE`` l'écarte (début de chemin collé à un mot ou à un chiffre),
# mais derrière une IP ou un domaine c'est une queue. Le port reste visible, seul le chemin sort.
_HOST_CATEGORIES = frozenset({Category.IP_PRIVATE, Category.IP_PUBLIC, Category.DOMAIN})
_HOST_TAIL_RE = re.compile(rf"(?::\d{{1,5}})?(?P<path>(?:/{_PATH_SEG}){{2,}}/?)")


def _scan(text: str, gaps: list[tuple[int, int]]) -> list[tuple[int, int, Category]]:
    """Détections sans chevauchement dans ``gaps`` : début le plus tôt, puis le plus spécifique."""
    candidates: list[tuple[int, int, int, Category, int]] = []
    for pos, endpos in gaps:
        for priority, finder in enumerate(_FINDERS):
            for start, end, category in finder(text, pos, endpos):
                candidates.append((start, priority, end, category, endpos))
    chosen: list[tuple[int, int, Category]] = []
    cursor = 0
    for start, _priority, end, category, endpos in sorted(candidates, key=lambda c: (c[0], c[1])):
        if start < cursor:
            continue
        chosen.append((start, end, category))
        cursor = end
        if category in _HOST_CATEGORIES:
            # La queue n'est cherchée que pour un hôte retenu, et elle est consommée : un chemin
            # contenant mille IP n'est lu qu'une fois (pas de coût quadratique). Sans elle, un
            # domaine de la queue (``private-repo.git``) gagnerait et laisserait ``/org/`` en clair.
            tail = _HOST_TAIL_RE.match(text, end, endpos)
            if tail is not None:
                chosen.append((tail.start("path"), tail.end("path"), Category.PATH))
                cursor = tail.end("path")
    return chosen


def detect(text: str) -> list[Detection]:
    """Détections automatiques de ``text``, triées et sans chevauchement (pas de vault requis).

    Jamais de ``HOST_INTERNAL``. ``USER``/``CRED`` uniquement pour l'identité d'une URL
    ``scheme://user:pass@reste`` : ``reste`` (tout ce qui suit le ``@``) sort en UN jeton ``URL``.
    Les placeholders déjà présents sont ignorés et jamais absorbés.

    Un match qui en chevauche un autre plus prioritaire perd son recouvrement ; sa queue
    (``.corp.local`` de ``10.0.0.5.corp.local``) est re-scannée, les valeurs déjà trouvées
    masquées, jusqu'à ce que plus rien ne change. Un chemin collé derrière une IP ou un domaine
    retenu, avec ou sans port (``corp.local:8080/etc/passwd``), sort en ``PATH`` (le port reste).
    """
    masked = list(text)
    taken = [match.span() for match in PLACEHOLDER_ANY_RE.finditer(text)]
    found = _placeholder_identity_remainders(text)
    for start, end, _category in found:
        masked[start:end] = _MASK * (end - start)
        taken.append((start, end))
    gaps = _gaps(len(text), taken)
    while gaps:
        new = _scan("".join(masked), gaps)
        if not new:
            break
        found.extend(new)
        for start, end, _category in new:
            masked[start:end] = _MASK * (end - start)
            taken.append((start, end))
        # Seuls les intervalles voisins d'une nouvelle valeur ont changé de contexte.
        starts = {start for start, _end, _category in new}
        ends = {end for _start, end, _category in new}
        gaps = [gap for gap in _gaps(len(text), taken) if gap[0] in ends or gap[1] in starts]
    return [Detection(s, e, category, text[s:e]) for s, e, category in sorted(found)]


def tokenize(text: str, vault: PrivacyVault) -> str:
    """Remplace chaque valeur détectée de ``text`` par son placeholder (enregistré dans ``vault``).

    Une même valeur donne le même placeholder. N'émet ``USER``/``CRED`` que pour l'identité d'une
    URL ``scheme://user:pass@reste`` (mot de passe en ``CRED`` secret, jamais dans un jeton URL
    réhydratable, ``reste`` en un jeton ``URL``) ; un ``user:pass`` nu ou une option ``--password``
    restent en clair : appeler ``register_credentials`` AVANT ``tokenize``. Fail-closed : sur un
    vault purgé, ``register`` lève ``RuntimeError`` et rien n'est renvoyé en clair.
    """
    parts: list[str] = []
    cursor = 0
    for detection in detect(text):
        parts.append(text[cursor : detection.start])
        parts.append(vault.register(detection.value, detection.category))
        cursor = detection.end
    parts.append(text[cursor:])
    return "".join(parts)


# --- Identifiants (enregistrement explicite) -------------------------------------------------

_USER_KEYS = r"(?:username|user|login)"
_SECRET_KEYS = r"(?:password|passwd|passphrase|pwd|pass|secret|token|api[-_]?key)"
# Valeur d'option : entre guillemets, ou jusqu'au prochain espace / guillemet / séparateur shell.
_KV_VALUE = r"(?P<val>\"[^\"]*\"|'[^']*'|[^\s'\"&;]+)"


def _kv_re(keys: str) -> re.Pattern[str]:
    # ``--password x`` / ``--password=x`` (flag) ou ``password: x`` / ``DB_PASSWORD=x`` (clé).
    flag = rf"--?{keys}(?:=|\s+(?!-))"
    key = rf"(?:\w[\w-]*[_-])?{keys}[ \t]*[=:][ \t]*"
    return re.compile(rf"(?<![\w-])(?:{flag}|{key}){_KV_VALUE}", re.IGNORECASE)


_SECRET_KV_RE = _kv_re(_SECRET_KEYS)
_USER_KV_RE = _kv_re(_USER_KEYS)
# ``user:pass`` nu, éventuellement qualifié (``corp/admin:pass``, ``CORP\admin:pass``). Le mot de
# passe ne contient pas de ``:`` et doit finir le token, sauf un ``:port`` qui n'est admis que
# derrière un ``@hôte`` (``user:pass@host:22``) : ``Host:10.0.0.5:80`` n'est pas un identifiant.
_PAIR_RE = re.compile(
    r"(?<![\w@.:/\\%+-])"
    r"(?P<user>(?:[A-Za-z_][\w.-]{0,63}[/\\])?[A-Za-z_][\w.-]{0,63}):"
    r"(?P<pw>[^\s:/\\'\"][^\s:'\"]*)(?P<port>:\d{1,5})?(?=[\s'\"]|$)"
)
# ``pass@host[:port]`` en fin de token, avec un hôte sans ambiguïté (IPv4 ou nom pleinement qualifié
# à TLD alphabétique) : c'est l'hôte d'un ``user:pass@host`` nu, pas la fin du mot de passe. Un
# suffixe douteux (``P@ss.word1``) reste dans le mot de passe : on préfère cacher trop que trop peu.
_PW_HOST_SUFFIX_RE = re.compile(
    r"(?P<pw>.+)@(?:\d{1,3}(?:\.\d{1,3}){3}|[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,})(?::\d+)?"
)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value.rstrip(".,")


class _Found(NamedTuple):
    """Match structurel : ``values`` sont les (valeur, catégorie) à enregistrer."""

    start: int
    priority: int  # départage deux matchs de même début : le plus petit gagne
    end: int
    values: tuple[tuple[str, Category], ...]


def _pair_found(match: re.Match[str]) -> _Found | None:
    password = match["pw"].rstrip(".,;")
    host_suffix = _PW_HOST_SUFFIX_RE.fullmatch(password)
    if host_suffix is not None:
        password = host_suffix["pw"]
    elif match["port"]:
        return None
    if re.fullmatch(r"\d{1,5}", password):  # ``localhost:8080`` : un port, pas un mot de passe
        return None
    values = ((match["user"], Category.USER), (password, Category.CRED))
    return _Found(match.start(), 2, match.start("pw") + len(password), values)


def _credential_matches(text: str) -> list[tuple[str, Category]]:
    """(valeur, catégorie) trouvées dans ``text`` par structure, dans l'ordre d'apparition."""
    spans: list[_Found] = []
    for match in _URL_USERINFO_RE.finditer(text):
        values = ((match["user"], Category.USER), (match["pw"], Category.CRED))
        spans.append(_Found(match.start(), 0, match.end(), values))
    for pattern, category in ((_SECRET_KV_RE, Category.CRED), (_USER_KV_RE, Category.USER)):
        for match in pattern.finditer(text):
            values = ((_unquote(match["val"]), category),)
            spans.append(_Found(match.start(), 1, match.end(), values))
    for match in _PAIR_RE.finditer(text):
        pair = _pair_found(match)
        if pair is not None:
            spans.append(pair)

    found: list[tuple[str, Category]] = []
    cursor = 0
    for span in sorted(spans, key=lambda s: (s.start, s.priority)):
        if span.start >= cursor:
            found.extend(span.values)
            cursor = span.end
    # Une valeur vide, ou qui est (contient) un placeholder, n'est pas un secret à enregistrer.
    return [(v, c) for v, c in found if v and not PLACEHOLDER_ANY_RE.search(v)]


def register_credentials(text: str, vault: PrivacyVault) -> str:
    """Enregistre les identifiants que ``text`` désigne explicitement et les remplace.

    Reconnaît : ``user:pass`` (nu, qualifié ``dom/user:pass``, ou dans ``scheme://user:pass@host``),
    les options de mot de passe (``--password x``, ``--password=x``, ``password: x``,
    ``DB_PASSWORD=x``...) et d'utilisateur (``--user x``, ``login: x``...). Les utilisateurs
    passent en ``USER``, les secrets en ``CRED`` (donc non réhydratables sans ``allow_secret``).
    Toute autre occurrence d'une valeur enregistrée dans ``text`` est remplacée aussi (mot entier,
    ou collée à un flag court : ``-phunter2``).
    Les autres catégories (IP, URL...) ne sont pas touchées : voir ``tokenize``, à appeler ensuite
    (ordre recommandé : ``register_credentials`` puis ``tokenize``).
    """
    placeholders: dict[str, str] = {}
    for value, category in _credential_matches(text):
        # Chaque occurrence est enregistrée : une valeur vue une fois en CRED reste secrète.
        placeholder = vault.register(value, category)
        placeholders.setdefault(value, placeholder)
    if not placeholders:
        return text
    # Valeurs les plus longues d'abord : ``admin12`` ne doit pas être mangé par ``admin``.
    alternation = "|".join(re.escape(v) for v in sorted(placeholders, key=len, reverse=True))
    # Mot entier, ou collé à un flag court (``-phunter2``, ``-uroot``).
    pattern = re.compile(rf"(?:(?<!\w)|{_AFTER_SHORT_FLAG})(?:{alternation})(?!\w)")
    return pattern.sub(lambda m: placeholders[m.group()], text)
