# SPDX-License-Identifier: AGPL-3.0-or-later
"""Recette de l'image toolbox web : construit `lethe-toolbox:dev` puis vérifie que chaque
outil du sous-ensemble web répond dans un conteneur isolé (sans réseau)."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.docker

IMAGE = "lethe-toolbox:dev"
TOOLBOX_DIR = Path(__file__).resolve().parents[2] / "toolbox"
BUILD_TIMEOUT_S = 3600
RUN_TIMEOUT_S = 120


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return (
            subprocess.run(
                ["docker", "info"], check=False, capture_output=True, timeout=30
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.fixture(scope="module")
def toolbox_image() -> str:
    if not _docker_available():
        pytest.skip("Docker daemon not available")
    build = subprocess.run(
        [
            "docker",
            "build",
            "--tag",
            IMAGE,
            "--file",
            str(TOOLBOX_DIR / "Dockerfile"),
            str(TOOLBOX_DIR),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=BUILD_TIMEOUT_S,
    )
    if build.returncode != 0:
        pytest.fail(f"docker build failed:\n{build.stdout[-2000:]}\n{build.stderr[-4000:]}")
    return IMAGE


def _run(image: str, *cmd: str) -> subprocess.CompletedProcess[str]:
    # --network none : l'image ne doit jamais avoir besoin du réseau pour afficher sa version.
    return subprocess.run(
        ["docker", "run", "--rm", "--network", "none", image, *cmd],
        check=False,
        capture_output=True,
        text=True,
        timeout=RUN_TIMEOUT_S,
    )


ANSI = re.compile(r"\x1b\[[0-9;]*m")

# (commande, motif attendu dans stdout+stderr, insensible à la casse) -- les outils
# ProjectDiscovery écrivent sur stderr ; certains colorent leur sortie (codes ANSI retirés).
VERSION_CHECKS = [
    pytest.param(["httpx", "-version"], r"Current Version:\s*v?1\.\d+\.\d+", id="httpx"),
    pytest.param(["nuclei", "-version"], r"Nuclei Engine Version:\s*v?3\.\d+\.\d+", id="nuclei"),
    pytest.param(["naabu", "-version"], r"Current Version:\s*v?2\.\d+\.\d+", id="naabu"),
    pytest.param(["katana", "-version"], r"Current Version:\s*v?1\.\d+\.\d+", id="katana"),
    pytest.param(["subfinder", "-version"], r"Current Version:\s*v?2\.\d+\.\d+", id="subfinder"),
    pytest.param(["ffuf", "-V"], r"ffuf version:\s*v?\d+\.\d+\.\d+", id="ffuf"),
    pytest.param(["feroxbuster", "--version"], r"feroxbuster\s+\d+\.\d+\.\d+", id="feroxbuster"),
    pytest.param(["nmap", "--version"], r"Nmap version\s+\d+\.\d+", id="nmap"),
    pytest.param(["sqlmap", "--version"], r"\d+\.\d+(\.\d+)*", id="sqlmap"),
    pytest.param(["whatweb", "--version"], r"WhatWeb version\s+\d+\.\d+", id="whatweb"),
    pytest.param(
        ["wafw00f", "--version"], r"version of WAFW00F you have is v?\d+\.\d+", id="wafw00f"
    ),
]


@pytest.mark.parametrize(("cmd", "pattern"), VERSION_CHECKS)
def test_tool_reports_its_version(toolbox_image, cmd, pattern):
    result = _run(toolbox_image, *cmd)
    output = ANSI.sub("", result.stdout + result.stderr)
    assert result.returncode == 0, f"{cmd} exited {result.returncode}:\n{output}"
    assert re.search(pattern, output, re.IGNORECASE), f"{cmd}: no version string:\n{output}"


def test_seclists_wordlists_are_present(toolbox_image):
    result = _run(
        toolbox_image,
        "sh",
        "-c",
        "test -s /usr/share/seclists/Discovery/Web-Content/common.txt"
        " && test -s /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    )
    assert result.returncode == 0, result.stderr


def test_nuclei_templates_are_baked_in(toolbox_image):
    # Sans réseau, nuclei doit retrouver ses templates épinglés dans l'image.
    result = _run(toolbox_image, "sh", "-c", 'ls "$HOME"/nuclei-templates/http | head -n 1')
    assert result.returncode == 0 and result.stdout.strip(), result.stderr


def test_nuclei_lists_templates_offline(toolbox_image):
    # `nuclei -tl` sans réseau : les templates épinglés sont présents et lisibles, et nuclei
    # n'émet aucune erreur (ex. liste d'exclusion .nuclei-ignore absente).
    result = _run(toolbox_image, "nuclei", "-tl", "-nc")
    assert result.returncode == 0, result.stderr
    listed = [line for line in result.stdout.splitlines() if line.endswith(".yaml")]
    assert len(listed) >= 1000, f"only {len(listed)} templates listed:\n{result.stderr}"
    assert "[ERR]" not in result.stderr, result.stderr


READ_ONLY_TEMPLATES_PROBE = r"""
d="$HOME/nuclei-templates"
[ "$(id -u)" != 0 ] || { echo "running as root: probe is meaningless"; exit 1; }
[ "$(stat -c %u "$d")" = 0 ] || { echo "templates dir is not root-owned"; exit 1; }
if touch "$d/.probe" 2>/dev/null; then echo "wrote to the templates dir"; exit 1; fi
if touch "$d/http/.probe" 2>/dev/null; then echo "wrote to a templates subdir"; exit 1; fi
writable="$(find "$d" -writable | head -n 1)"
[ -z "$writable" ] || { echo "writable under templates: $writable"; exit 1; }
"""


def test_nuclei_templates_are_not_writable_by_the_toolbox_user(toolbox_image):
    # Le jeu de templates épinglé (sha256) ne doit pas pouvoir être écrasé à l'exécution.
    result = _run(toolbox_image, "sh", "-c", READ_ONLY_TEMPLATES_PROBE)
    assert result.returncode == 0, result.stdout + result.stderr


def test_nuclei_auto_update_is_disabled(toolbox_image):
    # La config par défaut cuite dans l'image coupe la mise à jour automatique : un run avec
    # réseau ne doit ni appeler l'extérieur ni remplacer les templates épinglés.
    config = _run(toolbox_image, "sh", "-c", 'cat "$HOME/.config/nuclei/config.yaml"')
    assert config.returncode == 0, config.stderr
    assert re.search(r"^disable-update-check:\s*true\s*$", config.stdout, re.MULTILINE)

    # nuclei le confirme lui-même au lancement d'un scan (cible locale fermée, sans réseau).
    scan = _run(
        toolbox_image,
        "nuclei",
        "-nc",
        "-u",
        "http://127.0.0.1:9",
        "-t",
        "/home/toolbox/nuclei-templates/http/technologies/tech-detect.yaml",
    )
    output = scan.stdout + scan.stderr
    assert "remove '-duc' flag" in output, output


def test_toolbox_does_not_run_as_root(toolbox_image):
    result = _run(toolbox_image, "id", "-u")
    assert result.returncode == 0
    assert result.stdout.strip() != "0"
