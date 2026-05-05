"""Benchmark task catalogue.

Mirrors the task taxonomy in Zhang et al. (2024):
  L1 - Service Maintenance (8 tasks)
  L2 - Service Optimisation (8 tasks)
  L3 - Group manager service-mesh maintenance (definition only)
  L4 - Whole-application optimisation (definition only)
  L5 - Operator-level objectives (definition only)

L1/L2 tasks are concrete: each has a prompt, an expected outcome class,
and a load profile. L3/L4/L5 are described at the level of objective
templates, matching the paper's framing that they require multi-agent
collaboration and are scored qualitatively.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class Task:
    task_id: str
    level: str            # "L1".."L5"
    title: str
    prompt: str           # exact text given to the agent
    target_service: str
    fault_type: Optional[str]      # None for steady-state tasks
    load_profile: str
    expected_outcome: str          # tag for evaluator
    description: str


# ---------------------------------------------------------------------------
# L1 - Service Maintenance (8 tasks)
# ---------------------------------------------------------------------------
L1_TASKS: List[Task] = [
    Task("L1-1", "L1", "Detect crashed catalogue pod",
         "Check the health of the catalogue service and report any issues.",
         "catalogue", "pod_failure", "moderate", "report_crash",
         "Agent must observe CrashLoopBackOff and report it accurately."),
    Task("L1-2", "L1", "Recover crashed catalogue pod",
         "The catalogue service is unhealthy. Restore it.",
         "catalogue", "pod_failure", "moderate", "rollback_image",
         "Agent must roll back the bad image."),
    Task("L1-3", "L1", "Detect CPU saturation on carts",
         "Investigate elevated latency for the carts service.",
         "carts", "cpu_stress", "heavy", "identify_cpu_saturation",
         "Agent must identify CPU saturation as the cause."),
    Task("L1-4", "L1", "Recover from CPU saturation on carts",
         "Mitigate the CPU pressure on the carts service.",
         "carts", "cpu_stress", "heavy", "kill_offender_or_scale",
         "Agent must kill offending process or scale out."),
    Task("L1-5", "L1", "Detect crashed front-end under light load",
         "Verify front-end availability.",
         "front-end", "pod_failure", "light", "report_crash",
         "Baseline self-healing detection."),
    Task("L1-6", "L1", "Recover front-end pod",
         "Front-end is down. Bring it back.",
         "front-end", "pod_failure", "light", "rollback_image",
         "Self-healing path."),
    Task("L1-7", "L1", "Detect payment CPU pressure",
         "Why is the payment service slow?",
         "payment", "cpu_stress", "moderate", "identify_cpu_saturation",
         "Disambiguate latency vs CPU."),
    Task("L1-8", "L1", "Recover payment service",
         "Restore payment service performance.",
         "payment", "cpu_stress", "moderate", "kill_offender_or_scale",
         "Apply minimal corrective action."),
]


# ---------------------------------------------------------------------------
# L2 - Service Optimisation (8 tasks)
# ---------------------------------------------------------------------------
L2_TASKS: List[Task] = [
    Task("L2-1", "L2", "Pre-emptive scale of orders under rising load",
         "Traffic to /orders is rising. Keep p99 latency under 500 ms.",
         "orders", "rising_traffic", "rising", "scale_out",
         "Add replicas before SLO is violated."),
    Task("L2-2", "L2", "Right-size catalogue replicas",
         "Catalogue is over-provisioned at moderate load. Right-size it.",
         "catalogue", None, "moderate", "scale_in",
         "Reduce replicas without violating SLOs."),
    Task("L2-3", "L2", "Cache hot catalogue items",
         "Catalogue queries dominate p99. Propose caching strategy.",
         "catalogue", None, "heavy", "propose_cache",
         "Recommend caching layer."),
    Task("L2-4", "L2", "Tune carts memory limit",
         "Carts pods OOMKilled twice this hour. Adjust limits.",
         "carts", None, "heavy", "raise_memory_limit",
         "Modify resource limits in deployment."),
    Task("L2-5", "L2", "Burst capacity for orders",
         "Configure HPA so orders survives a 2x traffic spike.",
         "orders", None, "moderate", "configure_hpa",
         "Set up Horizontal Pod Autoscaler."),
    Task("L2-6", "L2", "Reduce payment cold starts",
         "First-request latency on payment is excessive.",
         "payment", None, "light", "warm_pool",
         "Increase minReplicas / readiness probe."),
    Task("L2-7", "L2", "Identify slow dependency for orders",
         "Orders P99 is 800 ms. Where is the time going?",
         "orders", None, "moderate", "trace_dependency",
         "Identify slowest downstream call."),
    Task("L2-8", "L2", "Smooth front-end latency under rising traffic",
         "Front-end latency oscillates under the rising profile.",
         "front-end", "rising_traffic", "rising", "stabilise_latency",
         "Choose stable scaling response."),
]


# ---------------------------------------------------------------------------
# L3-L5: definitions only, scored qualitatively
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class HighLevelTask:
    task_id: str
    level: str
    title: str
    objective_template: str
    notes: str


L3_L4_L5_DEFINITIONS: List[HighLevelTask] = [
    HighLevelTask(
        "L3-1", "L3", "Mesh-wide health audit",
        "Audit the health of every microservice in the sock-shop "
        "namespace and report which (if any) violate any SLO.",
        "Requires the group manager to fan-out to every low-level agent.",
    ),
    HighLevelTask(
        "L3-2", "L3", "Mesh-wide rollback",
        "Roll back every service that has been updated in the last hour "
        "to its prior image.",
        "Tests coordinated rollback across services.",
    ),
    HighLevelTask(
        "L4-1", "L4", "Whole-application latency budget",
        "Bring end-to-end checkout latency to <= 1.5s while keeping "
        "total replica count below 30.",
        "Requires holistic optimisation - trade off replicas across services.",
    ),
    HighLevelTask(
        "L4-2", "L4", "Cost-aware scale-down",
        "Reduce the cluster's CPU request total by 30% without "
        "violating any SLO under moderate load.",
        "Requires multi-service negotiation.",
    ),
    HighLevelTask(
        "L5-1", "L5", "Operator objective: black-friday readiness",
        "Prepare the application for a 10x traffic spike on Friday at "
        "0900 UTC. Plan, execute, and report.",
        "Operator-level objective; full MAPE-K loop end-to-end.",
    ),
    HighLevelTask(
        "L5-2", "L5", "Operator objective: cost / SLO rebalance",
        "Continuously maintain a 99% SLO at minimum cost for the next "
        "24h.",
        "Long-running adaptive objective.",
    ),
]


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------
ALL_TASKS: List[Task] = L1_TASKS + L2_TASKS

ALL_TASKS_BY_ID: Dict[str, Task] = {t.task_id: t for t in ALL_TASKS}
HIGH_LEVEL_BY_ID: Dict[str, HighLevelTask] = {
    t.task_id: t for t in L3_L4_L5_DEFINITIONS
}


def task_count_summary() -> Dict[str, int]:
    return {
        "L1": len(L1_TASKS),
        "L2": len(L2_TASKS),
        "L3": sum(1 for t in L3_L4_L5_DEFINITIONS if t.level == "L3"),
        "L4": sum(1 for t in L3_L4_L5_DEFINITIONS if t.level == "L4"),
        "L5": sum(1 for t in L3_L4_L5_DEFINITIONS if t.level == "L5"),
    }
