# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vault éphémère : valeurs sensibles chiffrées en RAM, placeholders déterministes, TTL.

Le vault associe chaque valeur réelle sensible (IP, hôte, identifiants...) à un placeholder
stable ``<CATEGORIE>_<NNN>``. Il ne conserve que des copies chiffrées (Fernet) ; les clés de
chiffrement et de HMAC sont générées en mémoire à la construction et ne sont jamais écrites
sur disque. Passé son TTL (ou après ``purge``), le vault refuse de révéler quoi que ce soit.
"""

import base64
import hashlib
import hmac
import os
import threading
import time
from enum import Enum

from cryptography.fernet import Fernet


class Category(str, Enum):
    """Catégories de valeurs sensibles ; la valeur est le préfixe du placeholder."""

    IP_PRIVATE = "IP_PRIVATE"
    IP_PUBLIC = "IP_PUBLIC"
    HOST_INTERNAL = "HOST_INTERNAL"
    DOMAIN = "DOMAIN"
    URL = "URL"
    EMAIL = "EMAIL"
    PATH = "PATH"
    USER = "USER"
    CRED = "CRED"


class PrivacyVault:
    """Stockage par campagne : valeur réelle <-> placeholder, en RAM, chiffré, avec TTL.

    Invariant : aucune valeur en clair n'est conservée ni exposée (``repr``, ``__dict__``,
    logs). Seuls les chiffrés sont stockés ; ``rehydrate`` déchiffre à la demande.
    """

    def __init__(self, session_id: str, ttl_seconds: int = 86400) -> None:
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds doit être positif ou nul")
        self.session_id = session_id
        self._ttl_seconds = ttl_seconds
        self._created_at = time.monotonic()
        # Clés éphémères, jamais persistées : AEAD (Fernet = clé urlsafe-b64 de 32 octets) et HMAC.
        self._fernet: Fernet | None = Fernet(base64.urlsafe_b64encode(os.urandom(32)))
        self._hmac_key = os.urandom(32)
        self._lock = threading.RLock()
        # Empreinte HMAC -> placeholder (dédup) ; placeholder -> (catégorie, chiffré).
        self._by_fingerprint: dict[str, str] = {}
        self._by_placeholder: dict[str, tuple[Category, bytes]] = {}
        self._counters: dict[Category, int] = {}
        # Placeholders à protéger : marque "secret" collante (sticky), posée dès qu'une valeur
        # est enregistrée en CRED, quel que soit le placeholder sous lequel elle a été créée.
        self._secret_placeholders: set[str] = set()

    def __repr__(self) -> str:
        return (
            f"PrivacyVault(session_id={self.session_id!r}, "
            f"entries={len(self._by_placeholder)}, expired={self.is_expired()})"
        )

    def fingerprint(self, value: str) -> str:
        """HMAC-SHA256 hex de ``value`` sous la clé du vault (non réversible, propre au vault)."""
        return hmac.new(self._hmac_key, value.encode("utf-8"), hashlib.sha256).hexdigest()

    def register(self, value: str, category: Category) -> str:
        """Enregistre ``value`` et renvoie son placeholder (déterministe par valeur).

        Une valeur déjà connue garde le placeholder (et la catégorie) de sa première inscription.
        Si elle est (ne serait-ce qu'une fois) enregistrée en ``CRED``, son placeholder devient
        secret pour de bon : ``rehydrate`` exige alors ``allow_secret=True``.
        Lève ``RuntimeError`` si le vault a été purgé.
        """
        category = Category(category)
        fingerprint = self.fingerprint(value)
        with self._lock:
            fernet = self._fernet
            if fernet is None:
                raise RuntimeError("vault purgé : enregistrement impossible")
            known = self._by_fingerprint.get(fingerprint)
            if known is not None:
                if category is Category.CRED:
                    self._secret_placeholders.add(known)
                return known
            number = self._counters.get(category, 0) + 1
            self._counters[category] = number
            placeholder = f"{category.value}_{number:03d}"
            self._by_placeholder[placeholder] = (category, fernet.encrypt(value.encode("utf-8")))
            self._by_fingerprint[fingerprint] = placeholder
            if category is Category.CRED:
                self._secret_placeholders.add(placeholder)
            return placeholder

    def rehydrate(self, placeholder: str, allow_secret: bool = False) -> str | None:
        """Valeur réelle de ``placeholder``, ou ``None`` si inconnu, vault expiré/purgé,
        ou placeholder secret (valeur enregistrée en ``CRED``) sans ``allow_secret=True``."""
        if self.is_expired():
            return None
        with self._lock:
            fernet = self._fernet
            entry = self._by_placeholder.get(placeholder)
            if fernet is None or entry is None:
                return None
            _, token = entry
            if placeholder in self._secret_placeholders and not allow_secret:
                return None
            return fernet.decrypt(token).decode("utf-8")

    def category_of(self, placeholder: str) -> Category | None:
        """Catégorie de ``placeholder`` ; ``None`` si inconnu ou purgé."""
        with self._lock:
            entry = self._by_placeholder.get(placeholder)
        return None if entry is None else entry[0]

    def is_expired(self) -> bool:
        """Vrai si le TTL est écoulé (horloge monotone) ou si le vault a été purgé."""
        if self._fernet is None:
            return True
        return time.monotonic() - self._created_at >= self._ttl_seconds

    def purge(self) -> None:
        """Efface toutes les données et la clé de chiffrement ; le vault est ensuite clos."""
        with self._lock:
            self._by_fingerprint.clear()
            self._by_placeholder.clear()
            self._counters.clear()
            self._secret_placeholders.clear()
            self._fernet = None

    def known_fingerprints(self) -> set[str]:
        """Copie de l'ensemble des empreintes HMAC des valeurs enregistrées."""
        with self._lock:
            return set(self._by_fingerprint)
