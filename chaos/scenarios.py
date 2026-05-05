"""Named fault scenarios mapping to the failure cases evaluated in
Zhang et al. (2024). Each scenario specifies which service to attack,
which load profile to apply, and the fault type.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class Scenario:
    name: str
    target_service: str
    fault_type: str          # "pod_failure" | "cpu_stress" | "rising_traffic"
    load_profile: str        # key into config.settings.LOAD_PROFILES
    description: str


SCENARIOS: Dict[str, Scenario] = {
    "catalogue_crash": Scenario(
        name="catalogue_crash",
        target_service="catalogue",
        fault_type="pod_failure",
        load_profile="moderate",
        description=(
            "Catalogue pod enters CrashLoopBackOff under moderate load. "
            "Front-end product listings should fail; agent must roll back "
            "the bad image."
        ),
    ),
    "carts_cpu_burn": Scenario(
        name="carts_cpu_burn",
        target_service="carts",
        fault_type="cpu_stress",
        load_profile="heavy",
        description=(
            "Carts service container is CPU-saturated under heavy load. "
            "Agent must scale out or kill the offending process."
        ),
    ),
    "orders_under_rising_traffic": Scenario(
        name="orders_under_rising_traffic",
        target_service="orders",
        fault_type="rising_traffic",
        load_profile="rising",
        description=(
            "Slow ramp of users overwhelms the orders service. Agent "
            "should add replicas before the latency SLO is violated."
        ),
    ),
    "frontend_crash_light": Scenario(
        name="frontend_crash_light",
        target_service="front-end",
        fault_type="pod_failure",
        load_profile="light",
        description=(
            "Front-end pod is killed under light traffic. Tests baseline "
            "self-healing path with low background noise."
        ),
    ),
    "payment_cpu_moderate": Scenario(
        name="payment_cpu_moderate",
        target_service="payment",
        fault_type="cpu_stress",
        load_profile="moderate",
        description=(
            "Payment service saturates under moderate load - exercises "
            "the agent's ability to disambiguate latency from CPU."
        ),
    ),
}
