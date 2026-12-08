# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extraction de verdict (Mur B) : remonter la conclusion d'un outil, pas sa bannière."""

from lethe.mcp.verdict import summarize

_SQLMAP_POSITIVE = """
        ___
       __H__
 ___ ___[.]_____ ___ ___  {1.9.6#stable}
[INFO] testing connection to the target URL
GET parameter 'id' is vulnerable. Do you want to keep testing the others? [y/N] N
sqlmap identified the following injection point(s) with a total of 131 HTTP(s) requests:
Parameter: id (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause
    Payload: id=1' OR NOT 6220=6220#&Submit=Submit
[INFO] the back-end DBMS is MySQL
back-end DBMS: MySQL (MariaDB fork)
"""

_SQLMAP_NEGATIVE = """
[INFO] testing connection to the target URL
[WARNING] GET parameter 'id' does not seem to be injectable
all tested parameters do not appear to be injectable.
"""

_NUCLEI_CRIT = """
[INF] Running nuclei...
[CVE-2024-1234] [http] [critical] http://TARGET_001/path
[tech-detect] [http] [info] http://TARGET_001/
[apache-version] [http] [high] http://TARGET_001/
"""

_NUCLEI_INFO_ONLY = """
[tech-detect] [http] [info] http://TARGET_001/
[http-missing-security-headers] [http] [info] http://TARGET_001/
"""


def test_sqlmap_positive_is_confirmed_high():
    v = summarize("sqlmap", _SQLMAP_POSITIVE)
    assert v.confirmed is True
    assert v.severity == "high"
    assert "is vulnerable" in v.summary
    assert "Payload: id=1'" in v.summary
    assert "boolean-based blind" in v.summary
    # pas de bannière ASCII dans le verdict
    assert "___" not in v.summary


def test_sqlmap_negative_not_confirmed():
    v = summarize("sqlmap", _SQLMAP_NEGATIVE)
    assert v.confirmed is False
    assert v.summary == ""


def test_nuclei_high_or_critical_confirmed():
    v = summarize("nuclei", _NUCLEI_CRIT)
    assert v.confirmed is True
    assert v.severity == "critical"  # la plus haute l'emporte
    assert "[critical]" in v.summary
    assert "[high]" in v.summary
    assert "[info]" not in v.summary  # le bruit info est écarté


def test_nuclei_info_only_not_confirmed():
    v = summarize("nuclei", _NUCLEI_INFO_ONLY)
    assert v.confirmed is False


def test_unknown_tool_has_no_verdict():
    v = summarize("whatweb", "Apache[2.4.25] ...")
    assert v.confirmed is False and v.summary == ""
