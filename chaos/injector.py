"""Live fault injection via kubectl.

Implements the three fault types from Zhang et al. (2024):
  * pod failure       -- patch deployment to use a non-functional image,
                         causing pods to enter CrashLoopBackOff
  * CPU stress        -- exec a CPU-saturating loop inside a running pod
  * rising traffic    -- delegated to the Locust generator

All faults are reversible. `restore()` brings the cluster back to baseline.
"""
from __future__ import annotations

import logging
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from config.settings import KUBE_NAMESPACE

log = logging.getLogger(__name__)


def _run(cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    log.debug("$ %s", cmd)
    return subprocess.run(
        shlex.split(cmd),
        check=check,
        capture_output=True,
        text=True,
    )


@dataclass
class InjectorState:
    """Tracks original images so faults can be reversed."""

    original_images: Dict[str, str] = field(default_factory=dict)
    stress_pids: Dict[str, List[int]] = field(default_factory=dict)


class ChaosInjector:
    """Live `kubectl`-driven fault injector."""

    BAD_IMAGE = "registry.invalid/nonexistent:latest"

    def __init__(self, namespace: str = KUBE_NAMESPACE) -> None:
        self.namespace = namespace
        self.state = InjectorState()

    # ------------------------------------------------------------------
    # Pod failure
    # ------------------------------------------------------------------
    def kill_pod(self, deployment: str) -> None:
        """Force a deployment into CrashLoopBackOff by swapping its image."""
        current = _run(
            f"kubectl get deploy/{deployment} -n {self.namespace} "
            f"-o jsonpath='{{.spec.template.spec.containers[0].image}}'"
        ).stdout.strip("'")
        self.state.original_images[deployment] = current
        log.info("Patching %s to bad image (was %s)", deployment, current)
        _run(
            f"kubectl set image deployment/{deployment} "
            f"-n {self.namespace} "
            f"{deployment}={self.BAD_IMAGE}"
        )

    def restore_pod(self, deployment: str) -> None:
        original = self.state.original_images.pop(deployment, None)
        if not original:
            log.warning("No original image recorded for %s", deployment)
            return
        log.info("Restoring %s -> %s", deployment, original)
        _run(
            f"kubectl set image deployment/{deployment} "
            f"-n {self.namespace} "
            f"{deployment}={original}"
        )
        _run(
            f"kubectl rollout status deployment/{deployment} "
            f"-n {self.namespace} --timeout=120s"
        )

    # ------------------------------------------------------------------
    # CPU stress
    # ------------------------------------------------------------------
    def cpu_stress(self, deployment: str, cores: int = 1) -> None:
        pod = _run(
            f"kubectl get pods -n {self.namespace} "
            f"-l name={deployment} -o jsonpath='{{.items[0].metadata.name}}'"
        ).stdout.strip("'")
        if not pod:
            raise RuntimeError(f"No pod found for {deployment}")
        log.info("Spawning %d CPU-saturating loops in %s", cores, pod)
        # Background `yes` consumes a full core each. Use sh -c so we can
        # background within the exec context.
        for _ in range(cores):
            _run(
                f"kubectl exec -n {self.namespace} {pod} -- "
                f"sh -c 'yes > /dev/null 2>&1 &'",
                check=False,
            )

    def restore_cpu(self, deployment: str) -> None:
        pod = _run(
            f"kubectl get pods -n {self.namespace} "
            f"-l name={deployment} -o jsonpath='{{.items[0].metadata.name}}'"
        ).stdout.strip("'")
        if pod:
            log.info("Killing yes-loops in %s", pod)
            _run(
                f"kubectl exec -n {self.namespace} {pod} -- "
                f"sh -c 'pkill yes || true'",
                check=False,
            )

    # ------------------------------------------------------------------
    # Convenience
    # ------------------------------------------------------------------
    def restore_all(self) -> None:
        for dep in list(self.state.original_images):
            self.restore_pod(dep)


def main() -> None:
    """Tiny smoke test: kill the catalogue, wait, restore."""
    logging.basicConfig(level=logging.INFO)
    inj = ChaosInjector()
    inj.kill_pod("catalogue")
    time.sleep(20)
    inj.restore_pod("catalogue")


if __name__ == "__main__":
    main()
