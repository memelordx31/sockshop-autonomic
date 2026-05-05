"""Service Level Objectives for the Sockshop autonomic testbed.

Values are taken from the SLO targets described in Zhang et al. (2024),
Section IV. Each agent uses these thresholds during the Analyse phase
of its MAPE-K loop to decide whether the local service is healthy.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class SLO:
    """A single service-level objective."""

    name: str
    metric: str            # how the agent should query the metric
    threshold: float       # numeric bound
    comparator: str        # "<=", ">=", "<", ">"
    unit: str
    description: str


# Per Zhang et al., Table II
SLOS: Dict[str, SLO] = {
    "p99_latency": SLO(
        name="p99_latency",
        metric=(
            'histogram_quantile(0.99, '
            'sum(rate(request_duration_seconds_bucket[1m])) by (le))'
        ),
        threshold=0.5,           # 500 ms
        comparator="<=",
        unit="seconds",
        description=(
            "Service-level p99 request latency must stay at or below "
            "500 ms across the front-end."
        ),
    ),
    "availability": SLO(
        name="availability",
        metric="kube_pod_status_ready",
        threshold=1.0,
        comparator=">=",
        unit="ratio",
        description=(
            "All pods of a service must be in Ready state to satisfy "
            "the availability SLO."
        ),
    ),
    "cpu_saturation": SLO(
        name="cpu_saturation",
        metric="container_cpu_usage_seconds_total",
        threshold=0.8,
        comparator="<=",
        unit="ratio_of_limit",
        description=(
            "No container should sustain CPU usage above 80% of its "
            "limit; sustained breach indicates saturation."
        ),
    ),
    "error_rate": SLO(
        name="error_rate",
        metric=(
            'sum(rate(request_duration_seconds_count{status=~"5.."}[1m])) '
            '/ sum(rate(request_duration_seconds_count[1m]))'
        ),
        threshold=0.01,           # 1% 5xx rate
        comparator="<=",
        unit="ratio",
        description="HTTP 5xx error rate must remain at or below 1%.",
    ),
}


def evaluate(slo_name: str, observed: float) -> bool:
    """Return True iff the observed value satisfies the SLO."""
    slo = SLOS[slo_name]
    if slo.comparator == "<=":
        return observed <= slo.threshold
    if slo.comparator == ">=":
        return observed >= slo.threshold
    if slo.comparator == "<":
        return observed < slo.threshold
    if slo.comparator == ">":
        return observed > slo.threshold
    raise ValueError(f"Unknown comparator: {slo.comparator}")
