# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests du vault éphémère : chiffré en RAM, dédup HMAC, TTL."""

import re

import pytest

from lethe.gateway import vault as vault_module
from lethe.gateway.vault import Category, PrivacyVault


def test_register_is_deterministic_per_value():
    v = PrivacyVault("s1")
    assert v.register("10.0.0.5", Category.IP_PRIVATE) == v.register("10.0.0.5", Category.IP_PRIVATE)


def test_placeholder_format():
    v = PrivacyVault("s1")
    ph = v.register("10.0.0.5", Category.IP_PRIVATE)
    assert re.fullmatch(r"IP_PRIVATE_\d{3,}", ph)


def test_distinct_values_distinct_placeholders():
    v = PrivacyVault("s1")
    assert v.register("10.0.0.5", Category.IP_PRIVATE) != v.register("10.0.0.6", Category.IP_PRIVATE)


def test_rehydrate_roundtrip():
    v = PrivacyVault("s1")
    ph = v.register("secret-host", Category.HOST_INTERNAL)
    assert v.rehydrate(ph) == "secret-host"


def test_rehydrate_unknown_returns_none():
    assert PrivacyVault("s1").rehydrate("IP_PRIVATE_999") is None


def test_expired_vault_refuses_rehydrate():   # Review Focus #4
    v = PrivacyVault("s1", ttl_seconds=0)
    ph = v.register("10.0.0.5", Category.IP_PRIVATE)
    assert v.is_expired() is True
    assert v.rehydrate(ph) is None


def test_plaintext_never_in_object_repr_or_dict():
    v = PrivacyVault("s1")
    v.register("10.0.0.5", Category.IP_PRIVATE)
    blob = repr(v) + repr(vars(v))
    assert "10.0.0.5" not in blob


def test_purge_clears_and_blocks():
    v = PrivacyVault("s1")
    ph = v.register("10.0.0.5", Category.IP_PRIVATE)
    v.purge()
    assert v.rehydrate(ph) is None


def test_fingerprint_matches_known():
    v = PrivacyVault("s1")
    v.register("10.0.0.5", Category.IP_PRIVATE)
    assert v.fingerprint("10.0.0.5") in v.known_fingerprints()


# --- Couverture complémentaire (au-delà du brief) -------------------------------------------


def test_category_values_are_exact():
    assert [c.value for c in Category] == [
        "IP_PRIVATE", "IP_PUBLIC", "HOST_INTERNAL", "DOMAIN", "URL",
        "EMAIL", "PATH", "USER", "CRED",
    ]  # fmt: skip
    assert Category.CRED == "CRED"  # Category(str, Enum)


def test_counters_are_per_category_and_zero_padded():
    v = PrivacyVault("s1")
    assert v.register("10.0.0.5", Category.IP_PRIVATE) == "IP_PRIVATE_001"
    assert v.register("10.0.0.6", Category.IP_PRIVATE) == "IP_PRIVATE_002"
    assert v.register("corp.example", Category.DOMAIN) == "DOMAIN_001"


def test_same_value_other_category_keeps_first_placeholder():
    v = PrivacyVault("s1")
    first = v.register("admin", Category.USER)
    assert v.register("admin", Category.PATH) == first
    assert v.category_of(first) is Category.USER


def test_category_of_known_and_unknown():
    v = PrivacyVault("s1")
    ph = v.register("a@corp.example", Category.EMAIL)
    assert v.category_of(ph) is Category.EMAIL
    assert v.category_of("EMAIL_999") is None


def test_stored_values_are_ciphertext_only():
    v = PrivacyVault("s1")
    secret = "10.0.0.5-very-distinctive"
    v.register(secret, Category.IP_PRIVATE)
    for store in (v._by_placeholder, v._by_fingerprint):
        assert secret.encode() not in repr(store).encode()
    for entry in v._by_placeholder.values():
        assert secret.encode() not in entry[1]  # entry = (category, ciphertext)


def test_ciphertext_is_not_deterministic_but_placeholder_is():
    a, b = PrivacyVault("s1"), PrivacyVault("s2")
    a.register("10.0.0.5", Category.IP_PRIVATE)
    b.register("10.0.0.5", Category.IP_PRIVATE)
    assert a._by_placeholder["IP_PRIVATE_001"][1] != b._by_placeholder["IP_PRIVATE_001"][1]


def test_fingerprint_is_hmac_sha256_hex_and_keyed_per_vault():
    a, b = PrivacyVault("s1"), PrivacyVault("s1")
    fp = a.fingerprint("10.0.0.5")
    assert re.fullmatch(r"[0-9a-f]{64}", fp)
    assert fp == a.fingerprint("10.0.0.5")
    assert fp != b.fingerprint("10.0.0.5")  # clé HMAC aléatoire par vault
    assert a.fingerprint("10.0.0.5") not in a.known_fingerprints()  # pas enregistré


def test_known_fingerprints_returns_a_copy():
    v = PrivacyVault("s1")
    v.register("10.0.0.5", Category.IP_PRIVATE)
    v.known_fingerprints().clear()
    assert len(v.known_fingerprints()) == 1


def test_ttl_elapses_with_clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(vault_module.time, "monotonic", lambda: now[0])
    v = PrivacyVault("s1", ttl_seconds=60)
    ph = v.register("10.0.0.5", Category.IP_PRIVATE)
    now[0] += 59
    assert v.is_expired() is False
    assert v.rehydrate(ph) == "10.0.0.5"
    now[0] += 1
    assert v.is_expired() is True
    assert v.rehydrate(ph) is None


def test_negative_ttl_rejected():
    with pytest.raises(ValueError):
        PrivacyVault("s1", ttl_seconds=-1)


def test_cred_requires_allow_secret():
    v = PrivacyVault("s1")
    ph = v.register("hunter2", Category.CRED)
    assert v.rehydrate(ph) is None
    assert v.rehydrate(ph, allow_secret=True) == "hunter2"


def test_cred_gate_is_sticky_when_value_first_seen_as_non_cred():
    v = PrivacyVault("s1")
    ph = v.register("admin", Category.USER)
    assert v.rehydrate(ph) == "admin"  # tant qu'elle n'est pas CRED, pas de garde
    assert v.register("admin", Category.CRED) == ph  # dédup par valeur : même placeholder
    assert v.rehydrate(ph) is None
    assert v.rehydrate(ph, allow_secret=True) == "admin"


def test_cred_gate_holds_when_value_first_seen_as_cred():
    v = PrivacyVault("s1")
    ph = v.register("admin", Category.CRED)
    assert v.register("admin", Category.USER) == ph
    assert v.rehydrate(ph) is None
    assert v.rehydrate(ph, allow_secret=True) == "admin"


def test_sticky_secret_does_not_bypass_expiry_or_purge(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(vault_module.time, "monotonic", lambda: now[0])
    v = PrivacyVault("s1", ttl_seconds=60)
    ph = v.register("admin", Category.USER)
    v.register("admin", Category.CRED)
    assert v.rehydrate(ph, allow_secret=True) == "admin"
    now[0] += 60
    assert v.rehydrate(ph, allow_secret=True) is None
    v.purge()
    assert not v._secret_placeholders
    assert v.rehydrate(ph, allow_secret=True) is None


def test_allow_secret_does_not_bypass_expiry():
    v = PrivacyVault("s1", ttl_seconds=0)
    ph = v.register("hunter2", Category.CRED)
    assert v.rehydrate(ph, allow_secret=True) is None


def test_purge_wipes_state_and_closes_vault():
    v = PrivacyVault("s1")
    ph = v.register("10.0.0.5", Category.IP_PRIVATE)
    v.purge()
    assert v.is_expired() is True
    assert v.known_fingerprints() == set()
    assert v.category_of(ph) is None
    assert not v._by_placeholder and not v._by_fingerprint and not v._counters
    with pytest.raises(RuntimeError):
        v.register("10.0.0.5", Category.IP_PRIVATE)


def test_repr_exposes_no_value_even_after_many_registrations():
    v = PrivacyVault("s1")
    values = [f"10.0.0.{i}" for i in range(1, 20)] + ["hunter2", "corp-db-01.internal"]
    for val in values:
        v.register(val, Category.IP_PRIVATE)
    blob = repr(v) + repr(vars(v)) + str(v)
    assert not any(val in blob for val in values)
