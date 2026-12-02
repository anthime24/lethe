# SPDX-License-Identifier: AGPL-3.0-or-later
from datetime import datetime

import pytest

from lethe.observability.events import Event


def test_now_builds_valid_event_with_iso_ts():
    e = Event.now("tool_call", phase="web", iteration=3, tool="whatweb", args={"target": "URL_001"})
    assert e.kind == "tool_call" and e.phase == "web" and e.iteration == 3
    assert e.data["tool"] == "whatweb"
    datetime.fromisoformat(e.ts)  # ne lève pas


def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        Event.now("wizard", phase="web", iteration=1)


def test_as_dict_flattens_data_at_root():
    d = Event.now("finding", phase="web", iteration=2, title="XSS", status="unconfirmed").as_dict()
    assert d["kind"] == "finding" and d["title"] == "XSS" and d["status"] == "unconfirmed"
    assert set(["ts", "phase", "iteration", "kind"]).issubset(d)


def test_as_dict_reserved_keys_win_over_data_collision():
    e = Event(ts="2026-01-01T00:00:00+00:00", phase="web", iteration=2, kind="finding",
              data={"kind": "spoof", "ts": "fake", "phase": "x", "iteration": 99, "title": "XSS"})
    d = e.as_dict()
    assert d["kind"] == "finding"
    assert d["phase"] == "web"
    assert d["iteration"] == 2
    assert d["ts"] == "2026-01-01T00:00:00+00:00"
    assert d["title"] == "XSS"
