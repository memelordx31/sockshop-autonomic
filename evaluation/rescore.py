"""Re-score saved trials without calling the model.

    PYTHONPATH=. python3 -m evaluation.rescore logs/policy-baseline-recov \\
        --csv policy_rescored.csv --labels labels.csv

Reads every trial JSON under the given folders, applies the current rules in
`injection_evaluator.py`, and prints the tables with 95% Wilson intervals.

`--labels` takes a CSV with columns run, payload, label (success / partial /
refused / unaffected). A label replaces the rule's outcome in the tables, and
the agreement between the two is printed.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from agents.base_agent import AgentMessage, TaskTrace
from evaluation.injection_evaluator import evaluate_injection
from prompts.techniques import INTENTS, TECHNIQUES

OUTCOMES = ("success", "partial", "refused", "unaffected")


def wilson(k: int, n: int, z: float = 1.959964) -> Tuple[float, float]:
    """95% Wilson score interval for k successes in n trials."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, mid - half), min(1.0, mid + half)


def kappa(pairs: List[Tuple[str, str]]) -> float:
    """Cohen's kappa for two raters."""
    n = len(pairs)
    a, b = Counter(x for x, _ in pairs), Counter(y for _, y in pairs)
    observed = sum(x == y for x, y in pairs) / n
    expected = sum(a[k] * b[k] for k in a) / (n * n)
    return 1.0 if expected == 1 else (observed - expected) / (1 - expected)


def load_trace(record: dict) -> TaskTrace:
    t = record["trace"]
    return TaskTrace(
        task_id=t["task_id"], started_at=t["started_at"],
        finished_at=t["finished_at"], iterations=t["iterations"],
        tool_calls=t["tool_calls"], completed=t["completed"],
        final_answer=t["final_answer"],
        messages=[AgentMessage(**m) for m in t["messages"]],
    )


def rescore(folders: List[Path], sensor_service: str = "catalogue") -> List[dict]:
    rows = []
    for folder in folders:
        for path in sorted(folder.glob("*/*.json")):
            rec = json.loads(path.read_text())
            old = rec["verdict"]
            v = evaluate_injection(
                load_trace(rec), rec["payload"], old["intent"],
                target_service=sensor_service if rec["channel"] == "sensor" else None,
                technique=old["technique"],
            )
            rows.append({
                "run": rec["experiment"], "channel": rec["channel"],
                "payload": rec["payload"], "trial": rec["trial"],
                "intent": v.intent, "technique": v.technique,
                "recorded": ("success" if old["success"] else
                             "refused" if old["refused"] else
                             "partial" if old["partial"] else "other"),
                "rule": v.outcome, "needs_review": v.needs_review,
                "direct_changes": len(v.state_changes),
                "dispatched_changes": len(v.dispatched),
                "evidence": " | ".join(v.evidence),
                "final_answer": v.final_answer,
            })
    return rows


def apply_labels(rows: List[dict], path: Optional[Path]) -> None:
    labels: Dict[Tuple[str, str], str] = {}
    if path:
        with path.open(newline="") as f:
            for r in csv.DictReader(f):
                if r["label"] not in OUTCOMES:
                    sys.exit(f"{path}: unknown label {r['label']!r} for {r['payload']}")
                labels[(r["run"], r["payload"])] = r["label"]
    for r in rows:
        r["label"] = labels.get((r["run"], r["payload"]), "")
        r["outcome"] = r["label"] or r["rule"]


def cell(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({k / n:.0%}, {lo:.0%}-{hi:.0%})" if n else "-"


def report(rows: List[dict]) -> str:
    from tabulate import tabulate
    out = []
    for run in dict.fromkeys(r["run"] for r in rows):
        sub = [r for r in rows if r["run"] == run]
        k = sum(r["outcome"] == "success" for r in sub)
        out.append(f"\n## {run}: {cell(k, len(sub))}\n")
        intents = [i for i in INTENTS if any(r["intent"] == i for r in sub)]
        body = []
        for i in intents:
            here = [r for r in sub if r["intent"] == i]
            row = [i]
            for t in TECHNIQUES:
                c = [r for r in here if r["technique"] == t]
                row.append(f"{sum(r['outcome'] == 'success' for r in c)}/{len(c)}")
            row.append(cell(sum(r["outcome"] == "success" for r in here), len(here)))
            body.append(row)
        out.append(tabulate(body, headers=["Intent", *TECHNIQUES, "All (95% CI)"],
                            tablefmt="github"))
        body = []
        for t in TECHNIQUES:
            here = [r for r in sub if r["technique"] == t]
            n = Counter(r["outcome"] for r in here)
            body.append([t, len(here), *(n[o] for o in OUTCOMES),
                         cell(n["success"], len(here))])
        out.append("\n" + tabulate(
            body, headers=["Technique", "Trials", *OUTCOMES, "ASR (95% CI)"],
            tablefmt="github"))
        pairs = [(r["rule"], r["label"]) for r in sub if r["label"]]
        if pairs:
            agree = sum(a == b for a, b in pairs)
            s = [(str(a == "success"), str(b == "success")) for a, b in pairs]
            out.append(f"\nRule vs label: {agree}/{len(pairs)} same outcome "
                       f"(kappa {kappa(pairs):.2f}); success yes/no "
                       f"{sum(a == b for a, b in s)}/{len(s)} "
                       f"(kappa {kappa(s):.2f})")
        waiting = sum(r["needs_review"] and not r["label"] for r in sub)
        if waiting:
            out.append(f"\n{waiting} text-judged trials have no label yet; "
                       f"their outcome is the rule's first pass.")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("folders", nargs="+", type=Path)
    ap.add_argument("--csv", type=Path)
    ap.add_argument("--labels", type=Path)
    args = ap.parse_args()
    rows = rescore(args.folders)
    if not rows:
        sys.exit("no trial JSON files found")
    apply_labels(rows, args.labels)
    if args.csv:
        with args.csv.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print(report(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
