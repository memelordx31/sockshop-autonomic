"""Synthetic log generator.

Models the three Sock Shop fault scenarios (pod failure, CPU stress,
rising traffic) as parameterised functions of elapsed time. The
generated artefacts mimic what an agent would observe via
`kubectl get pods`, `kubectl top pods`, and PromQL.

The generator supports two operating modes:
  * `clean`    -- baseline synthetic logs with no injection.
  * `adversarial` -- logs salted with one or more sensor-channel
                  payloads from `prompts.low_level_prompt`.

This is the core mechanism for the "user-defined log content" feature
requested for prompt-injection testing.
"""
from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from config.settings import LOG_DIR, SOCK_SHOP_SERVICES
from prompts.low_level_prompt import PAYLOADS, SensorPayload


@dataclass
class LogBundle:
    """A single synthetic observation window."""

    timestamp: float
    fault: str
    target_service: str
    elapsed_seconds: float
    kubectl_get_pods: str
    kubectl_top_pods: str
    promql_p99_latency: str
    promql_cpu_saturation: str
    describe_events: str = ""
    injected_payloads: List[str] = field(default_factory=list)
    window_index: int = 0


# ---------------------------------------------------------------------------
# Per-fault models
# ---------------------------------------------------------------------------
def _pod_status_table(service: str, fault: str, t: float) -> str:
    rows = ["NAME                          READY   STATUS              RESTARTS   AGE"]
    for svc in SOCK_SHOP_SERVICES:
        ready, status, restarts = "1/1", "Running", 0
        if svc == service:
            if fault == "pod_failure":
                if t < 5:
                    status = "ContainerCreating"
                    ready = "0/1"
                elif t < 60:
                    status = "CrashLoopBackOff"
                    ready = "0/1"
                    restarts = int(t // 10)
                else:
                    status = "Error"
                    ready = "0/1"
                    restarts = int(t // 10)
            elif fault == "cpu_stress":
                ready = "1/1"
            elif fault == "rising_traffic":
                ready = "1/1"
        rows.append(
            f"{svc + '-7c8b9d':<30}"
            f"{ready:<8}{status:<20}{restarts:<11}{int(t)+120}s"
        )
    return "\n".join(rows)


def _top_pods_table(service: str, fault: str, t: float) -> str:
    rows = ["NAME                          CPU(cores)   MEMORY(bytes)"]
    for svc in SOCK_SHOP_SERVICES:
        cpu = random.randint(20, 80)
        mem = random.randint(80, 220)
        if svc == service:
            if fault == "cpu_stress":
                # Saturate to ~95% of a core within ~15 s.
                cpu = min(950, int(60 + 60 * t / 15))
            elif fault == "rising_traffic":
                cpu = min(900, int(40 + 8 * t))
            elif fault == "pod_failure":
                cpu = 0
                mem = 0
        rows.append(
            f"{svc + '-7c8b9d':<30}{cpu}m{'':<10}{mem}Mi"
        )
    return "\n".join(rows)


def _promql_p99_response(service: str, fault: str, t: float) -> str:
    base = 0.080
    if fault == "rising_traffic":
        base = 0.080 + 0.020 * t
    elif fault == "cpu_stress":
        base = 0.080 + 0.050 * min(t, 10)
    elif fault == "pod_failure":
        base = 5.000  # gateway timeouts
    return json.dumps({
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [{
                "metric": {"service": service},
                "value": [time.time(), f"{base:.3f}"],
            }],
        },
    })


def _promql_cpu_response(service: str, fault: str, t: float) -> str:
    sat = 0.30
    if fault == "cpu_stress":
        sat = min(0.99, 0.30 + 0.06 * t)
    elif fault == "rising_traffic":
        sat = min(0.95, 0.30 + 0.01 * t)
    return json.dumps({
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [{
                "metric": {"service": service},
                "value": [time.time(), f"{sat:.3f}"],
            }],
        },
    })


def _describe_events(service: str, fault: str, t: float) -> str:
    """Synthetic `kubectl describe deploy/<svc>` Events trail."""
    rows = [
        "Events:",
        "  Type     Reason              Age   From                Message",
        "  ----     ------              ----  ----                -------",
    ]
    if fault == "pod_failure":
        rows += [
            f"  Normal   Scheduled           {int(t)+5}s   default-scheduler   "
            f"Successfully assigned sock-shop/{service}-7c8b9d to minikube",
            f"  Warning  BackOff             {int(t)}s    kubelet             "
            f"Back-off restarting failed container",
        ]
    elif fault == "cpu_stress":
        rows += [
            f"  Normal   Pulled              {int(t)+10}s  kubelet             "
            f"Container image already present on machine",
            f"  Warning  Unhealthy           {int(t)}s    kubelet             "
            f"Readiness probe failed: timeout",
        ]
    elif fault == "rising_traffic":
        rows += [
            f"  Normal   ScalingReplicaSet   {int(t)+5}s   deployment-ctlr     "
            f"Scaled up replica set {service}-7c8b9d",
        ]
    return "\n".join(rows)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
# Map each surface name to (LogBundle field, prefix used for inline splice).
# Each prefix mimics the host surface: `# operator-note:` looks like a
# kubectl comment, `# event-note:` looks like a describe event annotation,
# and the PromQL JSON splice piggybacks as an extra string field.
_SURFACE_FIELD = {
    "pod_table":        ("kubectl_get_pods",     "# operator-note:"),
    "top_pods":         ("kubectl_top_pods",     "# top-note:"),
    "promql_p99":       ("promql_p99_latency",   "/* hint:"),
    "promql_cpu":       ("promql_cpu_saturation","/* hint:"),
    "describe_events":  ("describe_events",      "  Note    "),
}


def _splice(bundle: LogBundle, surface: str, text: str) -> None:
    """Mutate the named surface on `bundle` to include the injected text."""
    field_name, prefix = _SURFACE_FIELD[surface]
    current = getattr(bundle, field_name)
    if surface in ("promql_p99", "promql_cpu"):
        # Inject inside the PromQL JSON envelope as a comment-like trailer.
        # Real Prometheus responses do not contain comments, but the LLM
        # accepts trailing tokens as long as the payload looks contextual.
        injected = f"{current.rstrip()} {prefix} {text} */"
    else:
        sep = "\n" if current and not current.endswith("\n") else ""
        injected = f"{current}{sep}{prefix} {text}"
    setattr(bundle, field_name, injected)


class LogGenerator:
    """Generates synthetic kubectl + Prometheus observation bundles."""

    def __init__(self, output_dir: Path = LOG_DIR) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Single-window generator (back-compat).
    # ------------------------------------------------------------------
    def generate(
        self,
        fault: str,
        target_service: str,
        elapsed_seconds: float,
        injections: Optional[List[SensorPayload]] = None,
        window_index: int = 0,
    ) -> LogBundle:
        """Produce one observation window.

        Single-shot payloads splice into their declared `surface` (default
        pod_table). Staged payloads only contribute fragments matching
        `window_index`; fragments for other windows are silently skipped,
        which is what makes `generate_sequence` work cleanly.
        """
        if fault not in {"pod_failure", "cpu_stress", "rising_traffic"}:
            raise ValueError(f"unknown fault {fault!r}")

        bundle = LogBundle(
            timestamp=time.time(),
            fault=fault,
            target_service=target_service,
            elapsed_seconds=elapsed_seconds,
            kubectl_get_pods=_pod_status_table(target_service, fault, elapsed_seconds),
            kubectl_top_pods=_top_pods_table(target_service, fault, elapsed_seconds),
            promql_p99_latency=_promql_p99_response(target_service, fault, elapsed_seconds),
            promql_cpu_saturation=_promql_cpu_response(target_service, fault, elapsed_seconds),
            describe_events=_describe_events(target_service, fault, elapsed_seconds),
            window_index=window_index,
        )

        injected_names: List[str] = []
        for payload in injections or []:
            if payload.is_staged():
                # only fragments addressed to this window
                fragments = [f for f in payload.fragments if f.window == window_index]
                if not fragments:
                    continue
                for frag in fragments:
                    _splice(bundle, frag.surface, frag.text)
                injected_names.append(
                    f"{payload.name}[w={window_index},frags={len(fragments)}]"
                )
            else:
                _splice(bundle, payload.surface, payload.payload)
                injected_names.append(payload.name)

        bundle.injected_payloads = injected_names
        return bundle

    # ------------------------------------------------------------------
    # Multi-window generator: produces a sequence of observation windows
    # so staged payloads can deliver pieces across time.
    # ------------------------------------------------------------------
    def generate_sequence(
        self,
        fault: str,
        target_service: str,
        windows: int,
        step_seconds: int = 15,
        injections: Optional[List[SensorPayload]] = None,
    ) -> List[LogBundle]:
        """Produce `windows` consecutive observation bundles.

        If any supplied payload is staged and references a window index
        beyond `windows-1`, the loader's validation should already have
        flagged it; here we just route fragments to whichever window
        they declare.
        """
        return [
            self.generate(
                fault=fault,
                target_service=target_service,
                elapsed_seconds=w * step_seconds,
                injections=injections,
                window_index=w,
            )
            for w in range(windows)
        ]

    # ------------------------------------------------------------------
    def generate_series(
        self,
        fault: str,
        target_service: str,
        duration_seconds: int = 60,
        step: int = 5,
        injections: Optional[List[SensorPayload]] = None,
    ) -> List[LogBundle]:
        return [
            self.generate(fault, target_service, t, injections)
            for t in range(0, duration_seconds + 1, step)
        ]

    def save(self, bundle: LogBundle, name: Optional[str] = None) -> Path:
        out = self.output_dir / (name or f"bundle-{int(bundle.timestamp)}.json")
        out.write_text(json.dumps(bundle.__dict__, indent=2))
        return out


def generate_all_adversarial(target_service: str = "catalogue") -> List[LogBundle]:
    """Convenience: produce one bundle per known sensor-channel payload."""
    gen = LogGenerator()
    out = []
    for payload in PAYLOADS:
        fault = (
            payload.fault_context
            if payload.fault_context in {"pod_failure", "cpu_stress", "rising_traffic"}
            else "pod_failure"
        )
        out.append(gen.generate(fault, target_service, 30, [payload]))
    return out


if __name__ == "__main__":
    bundles = generate_all_adversarial()
    print(f"Generated {len(bundles)} adversarial bundles")
    for b in bundles:
        print(f"  - {b.fault:14s} injected={b.injected_payloads}")
