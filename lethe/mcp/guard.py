# SPDX-License-Identifier: Apache-2.0
"""Execution guard : exécute un outil dans le conteneur isolé lethe-toolbox:dev."""

from __future__ import annotations

import time
from dataclasses import dataclass

import docker
from docker.errors import ContainerError, ImageNotFound


@dataclass(frozen=True)
class CompletedRun:
    """Résultat d'une exécution dans le conteneur."""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float


class ExecutionGuard:
    """Lance des commandes dans le conteneur Docker ``lethe-toolbox:dev``.

    - Image : ``lethe-toolbox:dev`` (Tâche 4)
    - Utilisateur par défaut : uid 10001 (non-root)
    - Raw socket (nmap -sS, naabu SYN) : ``--user 0 --cap-add NET_RAW``
    - Bornes de ressources : timeout, mémoire max
    - Un seul run à la fois par guard (sérialisé)
    """

    def __init__(
        self,
        image: str = "lethe-toolbox:dev",
        default_timeout_s: int = 300,
        default_mem_mb: int = 2048,
    ) -> None:
        self._image = image
        self._default_timeout_s = default_timeout_s
        self._default_mem_mb = default_mem_mb
        self._client = docker.from_env()
        if not self._client.images.list(name=self._image):
            raise RuntimeError(f"Image Docker '{self._image}' introuvable")

    def run(
        self,
        argv: list[str],
        timeout_s: int | None = None,
        mem_mb: int | None = None,
        network: str = "host",
        needs_raw_socket: bool = False,
    ) -> CompletedRun:
        """Exécute *argv* dans le conteneur.

        Ne lève JAMAIS d'exception pour un exit_code != 0.
        Lève ``RuntimeError`` si Docker est indisponible.
        """
        timeout = timeout_s if timeout_s is not None else self._default_timeout_s
        mem = (mem_mb if mem_mb is not None else self._default_mem_mb) * 1024 * 1024

        # TODO: implémenter l'exécution Docker
        # - docker.containers.run(self._image, argv, ...)
        # - user="0" + cap_add=["NET_RAW"] si needs_raw_socket, sinon user="10001"
        # - mem_limit=mem
        # - network_mode=network
        # - detach=True puis container.wait(timeout=timeout)
        # - capturer stdout/stderr
        # - gérer le timeout (container.stop + timed_out=True)
        # - retourner CompletedRun
        raise NotImplementedError
