# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests de la mémoire : épisodique, longue, distillation, filtre anti-fuite."""

import pytest

from lethe.gateway.vault import Category, PrivacyVault
from lethe.memory.distill import distill
from lethe.memory.embedder import LocalEmbedder
from lethe.memory.episodic import EpisodicMemory
from lethe.memory.longterm import Lesson, LongTermMemory
from lethe.memory.verify import is_safe, verify_lesson
from lethe.orchestrator.qualifier import Finding, FindingStatus, Severity


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def vault():
    v = PrivacyVault("test-mem")
    v.register("10.0.0.5", Category.IP_PRIVATE)
    v.register("http://10.0.0.5:3000", Category.URL)
    v.register("admin", Category.USER)
    v.register("secret123", Category.CRED)
    return v


@pytest.fixture
def longterm():
    lt = LongTermMemory()
    yield lt
    lt.close()


# ---------------------------------------------------------------------------
# Episodic
# ---------------------------------------------------------------------------

class TestEpisodicMemory:
    def test_record_and_retrieve(self):
        mem = EpisodicMemory()
        mem.record("recon", "nmap scan", "found 3 ports")
        assert len(mem) == 1
        assert mem.get_recent(1)[0].action == "nmap scan"

    def test_clear(self):
        mem = EpisodicMemory()
        mem.record("recon", "scan", "result")
        mem.clear()
        assert len(mem) == 0

    def test_get_phase(self):
        mem = EpisodicMemory()
        mem.record("recon", "a", "r1")
        mem.record("exploit", "b", "r2")
        mem.record("recon", "c", "r3")
        assert len(mem.get_phase("recon")) == 2


# ---------------------------------------------------------------------------
# Embedder
# ---------------------------------------------------------------------------

class TestEmbedder:
    def test_deterministic(self):
        emb = LocalEmbedder()
        v1 = emb.embed("hello world")
        v2 = emb.embed("hello world")
        assert v1 == v2

    def test_dimension(self):
        emb = LocalEmbedder()
        v = emb.embed("test")
        assert len(v) == emb.dimension

    def test_different_texts_different_vectors(self):
        emb = LocalEmbedder()
        v1 = emb.embed("SQL injection")
        v2 = emb.embed("XSS reflected")
        assert v1 != v2

    def test_batch(self):
        emb = LocalEmbedder()
        vecs = emb.embed_batch(["a", "b", "c"])
        assert len(vecs) == 3


# ---------------------------------------------------------------------------
# Long-term
# ---------------------------------------------------------------------------

class TestLongTermMemory:
    def test_store_and_count(self, longterm):
        lesson = Lesson(context_class="web", weakness="SQLi",
                        technique="blind", insight="time-based works")
        longterm.store(lesson)
        assert longterm.count() == 1

    def test_search_returns_relevant(self, longterm):
        longterm.store(Lesson(context_class="web", weakness="SQLi",
                              technique="union", insight="union select works"))
        longterm.store(Lesson(context_class="web", weakness="XSS",
                              technique="reflected", insight="script tag in param"))
        results = longterm.search("SQL injection")
        assert len(results) >= 1

    def test_list_all(self, longterm):
        longterm.store(Lesson(context_class="web", weakness="a",
                              technique="b", insight="c"))
        longterm.store(Lesson(context_class="web", weakness="d",
                              technique="e", insight="f"))
        assert len(longterm.list_all()) == 2


# ---------------------------------------------------------------------------
# Verify (anti-fuite)
# ---------------------------------------------------------------------------

class TestVerify:
    def test_clean_lesson_passes(self, vault):
        lesson = Lesson(context_class="web", weakness="SQL injection",
                        technique="blind boolean", insight="time-based works on login form")
        assert is_safe(lesson, vault)

    def test_placeholder_rejected(self, vault):
        lesson = Lesson(context_class="web", weakness="SQLi on URL_001",
                        technique="union", insight="extracted data")
        reasons = verify_lesson(lesson, vault)
        assert any("placeholder" in r for r in reasons)

    def test_real_ip_rejected(self, vault):
        lesson = Lesson(context_class="web", weakness="open port on 10.0.0.5",
                        technique="nmap", insight="port 3000 open")
        reasons = verify_lesson(lesson, vault)
        assert len(reasons) > 0

    def test_vault_value_rejected(self, vault):
        lesson = Lesson(context_class="web", weakness="login bypass",
                        technique="default creds", insight="used secret123")
        reasons = verify_lesson(lesson, vault)
        assert len(reasons) > 0


# ---------------------------------------------------------------------------
# Distill
# ---------------------------------------------------------------------------

class TestDistill:
    def test_unconfirmed_skipped(self, vault, longterm):
        findings = [
            Finding("weak", FindingStatus.UNCONFIRMED, Severity.LOW,
                    "scan", "HTTP 200", "URL_001"),
        ]
        stored, rejected = distill(findings, vault, longterm)
        assert stored == 0
        assert rejected == 0  # skipped, not rejected
        assert longterm.count() == 0

    def test_confirmed_stored(self, vault, longterm):
        findings = [
            Finding("SQLi found", FindingStatus.CONFIRMED, Severity.HIGH,
                    "boolean blind on login form", "differential response detected",
                    "URL_001"),
        ]
        stored, rejected = distill(findings, vault, longterm)
        assert stored == 1
        assert longterm.count() == 1

    def test_deidentified_no_placeholder(self, vault, longterm):
        findings = [
            Finding("XSS in URL_001", FindingStatus.EXPLOITED, Severity.HIGH,
                    "reflected XSS via URL_001 param",
                    "payload reflected in URL_001 response",
                    "URL_001"),
        ]
        distill(findings, vault, longterm)
        lessons = longterm.list_all()
        for lesson in lessons:
            text = f"{lesson.weakness} {lesson.technique} {lesson.insight}"
            assert "URL_001" not in text

    def test_no_real_values_in_lessons(self, vault, longterm):
        findings = [
            Finding("SQLi", FindingStatus.CONFIRMED, Severity.HIGH,
                    "blind", "differential", "URL_001"),
        ]
        distill(findings, vault, longterm)
        for lesson in longterm.list_all():
            text = f"{lesson.context_class} {lesson.weakness} {lesson.technique} {lesson.insight}"
            assert "10.0.0.5" not in text
            assert "secret123" not in text
            assert "admin" not in text
