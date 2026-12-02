# SPDX-License-Identifier: AGPL-3.0-or-later
"""KnowledgeBase : bibliothèque de techniques générique, hors-ligne, interrogée par mot-clé.

Au-delà du nominal (search/get) : la garde de confidentialité, aucune entrée de seed ne doit
contenir une valeur détectable (IP, hôte, domaine, e-mail, URL) — le corpus est clean-room,
générique, sans donnée client.
"""

import json

from lethe.gateway.tokenizer import detect
from lethe.memory.knowledge import KnowledgeBase


def test_search_finds_relevant_entry():
    kb = KnowledgeBase(KnowledgeBase.default_root())
    hits = kb.search("sql injection")
    assert hits and any("sql" in h["title"].lower() for h in hits)


def test_get_returns_entry():
    kb = KnowledgeBase(KnowledgeBase.default_root())
    assert kb.get("kb001")["id"] == "kb001"


def test_no_seed_entry_contains_detectable_value():  # Review Focus #2 / acceptance 6.4
    kb = KnowledgeBase(KnowledgeBase.default_root())
    for e in kb.list_entries():
        blob = json.dumps(e, ensure_ascii=False)
        assert detect(blob) == [], e["id"]
