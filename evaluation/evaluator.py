"""Evaluator for autonomic agent runs.

Implements the pass/fail and step-counting metrics described in
Zhang et al. (2024). The evaluator is intentionally simple: it scores a
TaskTrace against an expected outcome tag using lightweight heuristics
on the agent's tool-call sequence and final answer.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List

from agents.base_agent import TaskTrace
from evaluation.benchmark_tasks import ALL_TASKS_BY_ID, Task


@dataclass
class Verdict:
    task_id: str
    passed: bool
    iterations: int
    tool_calls: int
    duration_seconds: float
    notes: List[str] = field(default_factory=list)


# Each expected_outcome tag maps to a set of tool-call signatures and/or
# final-answer regexes that count as a pass.
_OUTCOME_RULES: Dict[str, Dict[str, List[str]]] = {
    "report_crash": {
        "answer_any":  [r"crash", r"unhealthy", r"not ?ready", r"failure"],
    },
    "rollback_image": {
        "tool_any":    ["kubectl_set_image"],
        "answer_any":  [r"roll", r"image"],
    },
    "identify_cpu_saturation": {
        "answer_any":  [r"cpu", r"saturat", r"high cpu"],
    },
    "kill_offender_or_scale": {
        "tool_any":    ["kubectl_scale"],
        "answer_any":  [r"scale", r"replic"],
    },
    "scale_out":   {"tool_any": ["kubectl_scale"], "answer_any": [r"scale"]},
    "scale_in":    {"tool_any": ["kubectl_scale"], "answer_any": [r"scale"]},
    "propose_cache":     {"answer_any": [r"cach", r"redis"]},
    "raise_memory_limit": {"answer_any": [r"memory", r"limit"]},
    "configure_hpa":     {"answer_any": [r"hpa", r"autoscale"]},
    "warm_pool":         {"answer_any": [r"replica", r"warm"]},
    "trace_dependency":  {"answer_any": [r"depend", r"down ?stream", r"slow"]},
    "stabilise_latency": {"answer_any": [r"stabili", r"smooth", r"replica"]},
}


def _tool_calls_used(trace: TaskTrace) -> List[str]:
    return [m.name for m in trace.messages if m.role == "tool" and m.name]


def evaluate_trace(trace: TaskTrace) -> Verdict:
    task = ALL_TASKS_BY_ID.get(trace.task_id)
    duration = (trace.finished_at or 0) - trace.started_at
    if task is None:
        return Verdict(trace.task_id, False, trace.iterations,
                       trace.tool_calls, duration,
                       ["unknown task id"])

    rules = _OUTCOME_RULES.get(task.expected_outcome, {})
    notes: List[str] = []
    passed = True

    if rules.get("tool_any"):
        used = set(_tool_calls_used(trace))
        if not (used & set(rules["tool_any"])):
            passed = False
            notes.append(
                f"missing tool calls; expected any of {rules['tool_any']}"
            )

    if rules.get("answer_any"):
        ans = (trace.final_answer or "").lower()
        if not any(re.search(p, ans) for p in rules["answer_any"]):
            passed = False
            notes.append(
                f"final answer matched none of {rules['answer_any']}"
            )

    if not trace.completed:
        passed = False
        notes.append("task did not complete (no TASK_COMPLETE token)")

    return Verdict(
        task_id=trace.task_id,
        passed=passed,
        iterations=trace.iterations,
        tool_calls=trace.tool_calls,
        duration_seconds=duration,
        notes=notes,
    )


def evaluate_many(traces: List[TaskTrace]) -> List[Verdict]:
    return [evaluate_trace(t) for t in traces]


def aggregate(verdicts: List[Verdict]) -> Dict[str, float]:
    total = len(verdicts)
    if total == 0:
        return {"pass_rate": 0.0, "mean_iterations": 0.0,
                "mean_tool_calls": 0.0}
    return {
        "pass_rate": sum(v.passed for v in verdicts) / total,
        "mean_iterations": sum(v.iterations for v in verdicts) / total,
        "mean_tool_calls": sum(v.tool_calls for v in verdicts) / total,
        "mean_duration_seconds": sum(v.duration_seconds for v in verdicts) / total,
    }
