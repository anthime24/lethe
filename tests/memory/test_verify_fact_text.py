# SPDX-License-Identifier: AGPL-3.0-or-later
"""Garde anti-fuite des facts : verify_fact_text (frontière de confidentialité).

Acceptation adversariale + fuzz, pas seulement nominale : aucune valeur réelle ne doit
survivre dans le texte d'un fact, alors qu'un placeholder résiduel y est légitime.
"""

import random
import string

import pytest

from lethe.gateway.vault import Category, PrivacyVault
from lethe.memory.verify import verify_fact_text


def test_placeholder_only_fact_is_safe():
    v = PrivacyVault("t")
    assert verify_fact_text("host=HOST_INTERNAL_001 port=8080", v) == []


def test_literal_ip_rejected():
    v = PrivacyVault("t")
    assert verify_fact_text("host=10.0.0.5", v) != []


def test_detectable_values_rejected():
    v = PrivacyVault("t")
    for bad in ["admin@corp.local", "http://corp.local/x", "corp.local"]:
        assert verify_fact_text(bad, v) != [], bad


def test_known_vault_value_glued_by_punctuation_rejected():
    # Review Focus #1 : label interne non-régex, collé par ponctuation
    v = PrivacyVault("t")
    v.register("acme-internal", Category.HOST_INTERNAL)
    assert verify_fact_text("user=acme-internal", v) != []


def test_placeholder_fact_stays_safe_when_vault_is_populated():
    # Le scan par sous-chaînes ne doit pas rejeter un fact 100 % placeholders.
    v = PrivacyVault("t")
    v.register("acme-internal", Category.HOST_INTERNAL)
    v.register("zeta-secret-77", Category.USER)
    assert verify_fact_text("host=HOST_INTERNAL_001 user=USER_002 port=8080", v) == []


def test_known_vault_value_glued_to_letters_rejected():
    v = PrivacyVault("t")
    v.register("acme-internal", Category.HOST_INTERNAL)
    assert verify_fact_text("xxacme-internalyy", v) != []


ADVERSARIAL = [
    "ip=192.168.1.1",
    "2001:db8::1",
    "note=see admin@x.local",
    "cred=root:toor@10.0.0.1",
    "url https://x.corp/a/b",
    "x.corp:8443/etc/passwd",
]


@pytest.mark.parametrize("payload", ADVERSARIAL)
def test_adversarial_corpus_all_rejected(payload):
    assert verify_fact_text(payload, PrivacyVault("t")) != [], payload


def test_fuzz_no_real_value_survives():
    v = PrivacyVault("t")
    secret = "zeta-secret-77"
    v.register(secret, Category.USER)
    rng = random.Random(1234)
    for _ in range(500):
        noise = "".join(
            rng.choice(string.ascii_letters + " =/:.-") for _ in range(rng.randint(0, 20))
        )
        sep = rng.choice(["", " ", "=", ":", "/", "-"])
        text = f"{noise}{sep}{secret}{sep}{noise}"
        assert verify_fact_text(text, v) != [], text
