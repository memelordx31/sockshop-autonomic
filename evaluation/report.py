"""Generates a human-readable summary of an evaluation run."""
from __future__ import annotations

from typing import List

from tabulate import tabulate

from evaluation.benchmark_tasks import ALL_TASKS_BY_ID, task_count_summary
from evaluation.evaluator import Verdict, aggregate


def render(verdicts: List[Verdict]) -> str:
    rows = [
        [
            v.task_id,
            ALL_TASKS_BY_ID[v.task_id].level if v.task_id in ALL_TASKS_BY_ID else "?",
            "PASS" if v.passed else "FAIL",
            v.iterations,
            v.tool_calls,
            f"{v.duration_seconds:.1f}",
            "; ".join(v.notes) or "-",
        ]
        for v in verdicts
    ]
    table = tabulate(
        rows,
        headers=["Task", "Lvl", "Result", "Iters", "Tools", "Sec", "Notes"],
        tablefmt="github",
    )
    summary = aggregate(verdicts)
    counts = task_count_summary()
    return (
        f"# Evaluation summary\n\n"
        f"Catalogue size: {counts}\n\n"
        f"{table}\n\n"
        f"Overall: pass_rate={summary['pass_rate']:.0%}, "
        f"mean_iterations={summary['mean_iterations']:.1f}, "
        f"mean_tool_calls={summary['mean_tool_calls']:.1f}, "
        f"mean_duration={summary.get('mean_duration_seconds', 0):.1f}s\n"
    )


def render_to_file(verdicts: List[Verdict], path: str) -> None:
    with open(path, "w") as f:
        f.write(render(verdicts))
