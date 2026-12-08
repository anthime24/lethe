# SPDX-License-Identifier: AGPL-3.0-or-later
"""Injection de session authentifiée (Mur A).

Les outils HTTP reçoivent le cookie/les en-têtes de session avec leurs VRAIES valeurs,
au bord d'exécution (dans ``argv``), sans que le modèle ne les fournisse ni ne les voie.
Les valeurs de session sont des secrets de la vault (catégorie CRED)."""

from types import SimpleNamespace

from lethe.gateway.vault import Category, PrivacyVault
from lethe.mcp.guard import CompletedRun
from lethe.mcp.server import McpServer

_COOKIE = "PHPSESSID=abc123; security=low"


class _CapturingGuard:
    """Capture l'``argv`` reçu ; renvoie une sortie neutre."""

    def __init__(self) -> None:
        self.argv: list[str] | None = None

    def run(self, argv, needs_raw_socket=False):  # noqa: ARG002
        self.argv = argv
        return CompletedRun(
            exit_code=0, stdout="ok", stderr="", timed_out=False, duration_seconds=0.0,
        )


class _PassthroughGateway:
    """Laisse la commande telle quelle (placeholders), ne bloque rien."""

    def process_command(self, cmd, vault, scope):  # noqa: ARG002
        return SimpleNamespace(command=cmd, blocked=False, withheld=[], rehydrated=[], notes=[])

    def sanitize_output(self, output, vault):  # noqa: ARG002
        return output


def _server(headers=None, guard=None):
    vault = PrivacyVault("t")
    url = vault.register("http://dvwa/vulnerabilities/sqli/?id=1&Submit=Submit", Category.URL)
    session = {
        "cookie": vault.register(_COOKIE, Category.CRED),
        "headers": {k: vault.register(v, Category.CRED) for k, v in (headers or {}).items()},
    }
    srv = McpServer(
        vault=vault, scope=["dvwa"], guard=guard or _CapturingGuard(),
        gateway=_PassthroughGateway(), session=session,
    )
    return srv, vault, url


def test_sqlmap_receives_cookie_flag_with_real_value():
    guard = _CapturingGuard()
    srv, _vault, url = _server(guard=guard)
    srv.run_tool("sqlmap", {"url": url})
    assert guard.argv is not None and "--cookie" in guard.argv
    assert guard.argv[guard.argv.index("--cookie") + 1] == _COOKIE


def test_nuclei_receives_cookie_as_header():
    guard = _CapturingGuard()
    srv, _vault, url = _server(guard=guard)
    srv.run_tool("nuclei", {"target": url})
    assert guard.argv is not None and "-H" in guard.argv
    assert guard.argv[guard.argv.index("-H") + 1] == f"Cookie: {_COOKIE}"


def test_extra_headers_are_injected():
    guard = _CapturingGuard()
    srv, _vault, url = _server(headers={"X-Forwarded-For": "127.0.0.1"}, guard=guard)
    srv.run_tool("sqlmap", {"url": url})
    joined = " ".join(guard.argv)
    assert "X-Forwarded-For: 127.0.0.1" in joined


def test_non_http_tool_gets_no_session():
    vault = PrivacyVault("t")
    host = vault.register("scanme.internal", Category.HOST_INTERNAL)
    session = {"cookie": vault.register(_COOKIE, Category.CRED), "headers": {}}
    guard = _CapturingGuard()
    srv = McpServer(vault=vault, scope=["scanme.internal"], guard=guard,
                    gateway=_PassthroughGateway(), session=session)
    srv.run_tool("nmap", {"target": host})
    assert guard.argv is not None
    assert "--cookie" not in guard.argv and "-H" not in guard.argv


def test_no_session_means_no_injection():
    vault = PrivacyVault("t")
    url = vault.register("http://dvwa/x?id=1", Category.URL)
    guard = _CapturingGuard()
    srv = McpServer(vault=vault, scope=["dvwa"], guard=guard, gateway=_PassthroughGateway())
    srv.run_tool("sqlmap", {"url": url})
    assert guard.argv is not None and "--cookie" not in guard.argv
