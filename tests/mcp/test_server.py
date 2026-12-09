# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests du serveur MCP, du guard et du contrôle d'exfiltration typé."""


import pytest

from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE
from lethe.gateway.vault import Category, PrivacyVault
from lethe.mcp.guard import CompletedRun, ExecutionGuard
from lethe.mcp.server import McpServer
from lethe.mcp.tools import TOOLS, ArgRole

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def vault():
    v = PrivacyVault("test-session")
    v.register("10.0.0.5", Category.IP_PRIVATE)
    v.register("http://10.0.0.5:3000", Category.URL)
    v.register("admin", Category.USER)
    v.register("admin123", Category.CRED)
    return v


@pytest.fixture
def scope():
    return ["10.0.0.5", "IP_PRIVATE_001"]


class FakeGuard:
    """Simule l'ExecutionGuard sans Docker."""

    def __init__(self, stdout: str = "", stderr: str = "", exit_code: int = 0):
        self._stdout = stdout
        self._stderr = stderr
        self._exit_code = exit_code
        self.last_argv: list[str] | None = None

    def run(self, argv, **kwargs) -> CompletedRun:
        self.last_argv = argv
        return CompletedRun(
            exit_code=self._exit_code,
            stdout=self._stdout,
            stderr=self._stderr,
            timed_out=False,
            duration_seconds=0.1,
        )


# ---------------------------------------------------------------------------
# Tests des déclarations d'outils
# ---------------------------------------------------------------------------

class TestToolDeclarations:
    def test_all_web_tools_registered(self):
        expected = {"nmap", "nuclei", "httpx", "katana", "subfinder",
                    "ffuf", "sqlmap", "whatweb", "wafw00f", "feroxbuster", "naabu"}
        assert expected.issubset(TOOLS.keys())

    def test_every_tool_has_a_target(self):
        # Les outils locaux (lecture pure, hors pipeline réseau) n'ont pas de cible ;
        # tout outil non-local DOIT en déclarer une pour le contrôle d'exfiltration.
        for name, tool in TOOLS.items():
            if tool.local:
                continue
            targets = [a for a in tool.args if a.role == ArgRole.TARGET]
            assert targets, f"{name} has no TARGET argument"

    def test_naabu_needs_raw_socket(self):
        assert TOOLS["naabu"].needs_raw_socket is True

    def test_nmap_does_not_need_raw_socket_by_default(self):
        assert TOOLS["nmap"].needs_raw_socket is False


# ---------------------------------------------------------------------------
# Tests du contrôle d'exfiltration typé (AUTORITAIRE)
# ---------------------------------------------------------------------------

class TestExfiltrationControl:
    def test_target_in_scope_passes(self, vault, scope):
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(TOOLS["nmap"], {"target": "IP_PRIVATE_001"})
        assert errors == []

    def test_target_out_of_scope_rejected(self, vault, scope):
        """Un placeholder qui résout vers un host hors scope → erreur."""
        vault.register("evil.ninja", Category.DOMAIN)
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(TOOLS["nmap"], {"target": "DOMAIN_001"})
        assert len(errors) > 0

    def test_unknown_placeholder_target_rejected(self, vault, scope):
        """Un placeholder inventé (pas dans le vault) → erreur."""
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(TOOLS["nmap"], {"target": "IP_PUBLIC_999"})
        assert len(errors) > 0

    def test_data_args_not_checked_against_scope(self, vault, scope):
        """Les args DATA ne déclenchent pas le contrôle de scope."""
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(
            TOOLS["ffuf"],
            {"url": "URL_001", "wordlist": "/usr/share/seclists/common.txt"},
        )
        assert errors == []

    def test_glued_path_on_placeholder_in_scope_passes(self, vault, scope):
        """Le modèle recompose <placeholder-URL> + chemin/query découvert en recon
        (ex. URL_001/vulnerabilities/sqli/?id=1) : accepté si l'hôte réel est dans le scope."""
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(
            TOOLS["sqlmap"], {"url": "URL_001/vulnerabilities/sqli/?id=1"}
        )
        assert errors == []

    def test_glued_port_suffix_on_host_placeholder_passes(self, vault, scope):
        """Un suffixe port/chemin sur un placeholder d'hôte est une continuation valide."""
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(
            TOOLS["sqlmap"], {"url": "IP_PRIVATE_001:8080/app?id=1"}
        )
        assert errors == []

    def test_glued_path_out_of_scope_still_rejected(self, vault, scope):
        """Un suffixe de chemin ne contourne PAS le scope : l'hôte réhydraté reste vérifié."""
        vault.register("http://evil.ninja", Category.URL)  # URL_002
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(
            TOOLS["sqlmap"], {"url": "URL_002/path?x=1"}
        )
        assert len(errors) > 0

    def test_glued_non_path_suffix_rejected(self, vault, scope):
        """Un suffixe qui n'est pas une continuation (nouvel hôte collé après le token) → rejeté."""
        server = McpServer(vault, scope, guard=FakeGuard())
        errors = server.check_exfiltration(
            TOOLS["sqlmap"], {"url": "URL_001evil.example.com"}
        )
        assert len(errors) > 0


# ---------------------------------------------------------------------------
# Tests du serveur MCP (run_tool)
# ---------------------------------------------------------------------------

class TestRunTool:
    def test_output_is_retokenized(self, vault, scope):
        """La sortie renvoyée ne contient JAMAIS de valeur réelle."""
        fake = FakeGuard(stdout="Host 10.0.0.5 is up (0.001s latency)")
        server = McpServer(vault, scope, guard=fake)
        result = server.run_tool("nmap", {"target": "IP_PRIVATE_001", "flags": "-sV"})
        assert "10.0.0.5" not in result["output"]
        assert "error" not in result or result["error"] is None

    def test_placeholder_in_output_is_valid(self, vault, scope):
        """Les placeholders dans la sortie sont bien formés."""
        fake = FakeGuard(stdout="Found 10.0.0.5:3000 - Juice Shop")
        server = McpServer(vault, scope, guard=fake)
        result = server.run_tool("nmap", {"target": "IP_PRIVATE_001"})
        for match in PLACEHOLDER_ANY_RE.finditer(result["output"]):
            assert vault.category_of(match.group()) is not None

    def test_unknown_tool_returns_error(self, vault, scope):
        server = McpServer(vault, scope, guard=FakeGuard())
        result = server.run_tool("evil_tool_that_does_not_exist", {})
        assert result.get("error") is not None

    def test_target_out_of_scope_returns_error(self, vault, scope):
        """Exfiltration vers un host hors scope → erreur, pas d'exécution."""
        vault.register("evil.ninja", Category.DOMAIN)
        fake = FakeGuard()
        server = McpServer(vault, scope, guard=fake)
        result = server.run_tool("nmap", {"target": "DOMAIN_001"})
        assert result.get("error") is not None
        assert fake.last_argv is None  # PAS exécuté

    def test_timeout_returns_bounded_error(self, vault, scope):
        """Un timeout ne bloque pas indéfiniment."""
        fake = FakeGuard()
        fake.run = lambda argv, **kw: CompletedRun(
            exit_code=-1, stdout="partial", stderr="", timed_out=True, duration_seconds=300.0
        )
        server = McpServer(vault, scope, guard=fake)
        result = server.run_tool("nmap", {"target": "IP_PRIVATE_001"})
        assert result["timed_out"] is True

    def test_cred_never_in_output(self, vault, scope):
        """Un secret (CRED) ne doit JAMAIS apparaître dans la sortie."""
        fake = FakeGuard(stdout="login admin:admin123 successful")
        server = McpServer(vault, scope, guard=fake)
        result = server.run_tool("nmap", {"target": "IP_PRIVATE_001"})
        assert "admin123" not in result["output"]

    def test_command_built_from_typed_args(self, vault, scope):
        """La commande est construite à partir de la ToolDef, pas d'un shell brut."""
        fake = FakeGuard()
        server = McpServer(vault, scope, guard=fake)
        server.run_tool("nuclei", {"target": "URL_001", "severity": "critical"})
        # La commande doit commencer par "nuclei"
        assert fake.last_argv is not None
        assert fake.last_argv[0] == "nuclei"


# ---------------------------------------------------------------------------
# Tests du Guard (nécessitent Docker)
# ---------------------------------------------------------------------------

@pytest.mark.docker
class TestExecutionGuard:
    def test_simple_command(self):
        guard = ExecutionGuard()
        result = guard.run(["echo", "hello"])
        assert result.exit_code == 0
        assert "hello" in result.stdout

    def test_nonzero_exit_does_not_raise(self):
        guard = ExecutionGuard()
        result = guard.run(["false"])
        assert result.exit_code != 0

    def test_timeout_produces_timed_out(self):
        guard = ExecutionGuard(default_timeout_s=2)
        result = guard.run(["sleep", "60"], timeout_s=2)
        assert result.timed_out is True

    def test_runs_as_non_root_by_default(self):
        guard = ExecutionGuard()
        result = guard.run(["id", "-u"])
        assert result.stdout.strip() == "10001"

    def test_raw_socket_runs_as_root(self):
        guard = ExecutionGuard()
        result = guard.run(["id", "-u"], needs_raw_socket=True)
        assert result.stdout.strip() == "0"


# ---------------------------------------------------------------------------
# Tests list_tools
# ---------------------------------------------------------------------------

class TestListTools:
    def test_list_tools_returns_all(self, vault, scope):
        server = McpServer(vault, scope, guard=FakeGuard())
        tools = server.list_tools()
        names = {t["name"] for t in tools}
        assert "nmap" in names
        assert "nuclei" in names

    def test_tool_has_parameters_schema(self, vault, scope):
        server = McpServer(vault, scope, guard=FakeGuard())
        tools = server.list_tools()
        for tool in tools:
            assert "parameters" in tool or "input_schema" in tool


class TestServerInjectedArgs:
    """Args opérationnels (wordlist) cachés du modèle mais injectés côté serveur."""

    def test_wordlist_hidden_from_model_for_discovery_tools(self, vault, scope):
        server = McpServer(vault, scope, guard=FakeGuard())
        tools = {t["name"]: t for t in server.list_tools()}
        for name in ("ffuf", "feroxbuster"):
            props = tools[name]["parameters"]["properties"]
            assert "wordlist" not in props  # jamais exposé au modèle
            assert "flags" not in props     # plus de flags libres (le modèle les détournait)

    def test_wordlist_default_injected_and_model_value_ignored(self, vault, scope):
        server = McpServer(vault, scope, guard=FakeGuard())
        cmd = server.build_command(TOOLS["feroxbuster"], {"url": "URL_001"})
        assert "-w /usr/share/seclists/Discovery/Web-Content/common.txt" in cmd
        # même si le modèle tente de passer wordlist, l'arg caché garde la constante serveur
        cmd2 = server.build_command(TOOLS["feroxbuster"], {"url": "URL_001", "wordlist": "default"})
        assert cmd2.count("-w ") == 1 and "default" not in cmd2.split("-w ")[1].split()[0]
