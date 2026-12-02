# SPDX-License-Identifier: AGPL-3.0-or-later
"""Execution guard : exécute un outil dans le conteneur isolé lethe-toolbox:dev."""

from __future__ import annotations

import time
from dataclasses import dataclass

try:
    import docker
except ImportError:
    docker = None  # type: ignore[assignment]


@dataclass(frozen=True)
class CompletedRun:
    """Résultat d'une exécution dans le conteneur."""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float


class ExecutionGuard:
    """Lance des commandes dans le conteneur Docker ``lethe-toolbox:dev``."""

    def __init__(
        self,
        image: str = "lethe-toolbox:dev",
        default_timeout_s: int = 300,
        default_mem_mb: int = 2048,
    ) -> None:
        self._image = image
        self._default_timeout_s = default_timeout_s
        self._default_mem_mb = default_mem_mb
        if docker is None:
            raise RuntimeError("Le package 'docker' n'est pas installé")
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

        user = "0" if needs_raw_socket else "10001"
        cap_add = ["NET_RAW"] if needs_raw_socket else []

        t0 = time.monotonic()
        timed_out = False

        container = self._client.containers.run(
            self._image,
            argv,
            user=user,
            cap_add=cap_add if cap_add else None,
            mem_limit=mem,
            network_mode=network,
            detach=True,
            stdout=True,
            stderr=True,
        )

        try:
            result = container.wait(timeout=timeout)
            exit_code = result.get("StatusCode", -1)
        except Exception:
            timed_out = True
            exit_code = -1
            try:
                container.stop(timeout=5)
            except Exception:
                try:
                    container.kill()
                except Exception:
                    pass

        duration = time.monotonic() - t0

        try:
            stdout = container.logs(stdout=True, stderr=False).decode(errors="replace")
            stderr = container.logs(stdout=False, stderr=True).decode(errors="replace")
        except Exception:
            stdout = ""
            stderr = ""

        try:
            container.remove(force=True)
        except Exception:
            pass

        return CompletedRun(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            duration_seconds=duration,
        )
