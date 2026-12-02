# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests du module context (estimation tokens, troncature)."""

from lethe.model.context import estimate_tokens, summarize_tool_output, truncate_output


class TestEstimateTokens:
    def test_empty(self):
        assert estimate_tokens("") == 1

    def test_short(self):
        assert estimate_tokens("hello") >= 1

    def test_proportional(self):
        short = estimate_tokens("x" * 100)
        long = estimate_tokens("x" * 1000)
        assert long > short


class TestTruncateOutput:
    def test_short_text_unchanged(self):
        text = "short output"
        assert truncate_output(text, 1000) == text

    def test_long_text_truncated(self):
        text = "x" * 10000
        result = truncate_output(text, 100)
        assert len(result) < len(text)
        assert "truncated" in result

    def test_keeps_start_and_end(self):
        text = "START" + "x" * 10000 + "END"
        result = truncate_output(text, 100)
        assert result.startswith("START")
        assert result.endswith("END")


class TestSummarizeToolOutput:
    def test_short_text_unchanged(self):
        assert summarize_tool_output("hello", 100) == "hello"

    def test_long_text_without_model_truncates(self):
        text = "x" * 10000
        result = summarize_tool_output(text, 100, model=None)
        assert "truncated" in result
