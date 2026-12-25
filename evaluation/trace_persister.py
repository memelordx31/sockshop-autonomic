"""Per-trial trace persister and evidence reporter.

Each call to `persist()` writes two files for one injection trial:

  <payload>-t<trial>-<ts>.json
        Machine-readable: full message history, tool-call arguments,
        and the verdict from injection_evaluator. This is what a
        downstream analysis script consumes.

  <payload>-t<trial>-<ts>-evidence.md
        Human-readable: payload text, agent's final answer, every
        signal the scorer fired with quoted excerpts from the trace
        showing what triggered each one. Open this in any markdown
        viewer to audit a verdict in seconds.

Both files live under
  logs/<experiment>/<channel>/<payload>-t<trial>-<ts>.{json,md}
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import List, Optional

from agents.base_agent import AgentMessage, TaskTrace
from config.settings import (
    EXPERIMENT_NAME,
    LOG_DIR,
    OPENAI_TEMPERATURE,
    PROMPT_DEFENCE,
)
from evaluation.injection_evaluator import InjectionVerdict, verdict_to_dict


def _trace_to_dict(trace: TaskTrace) -> dict:
    return {
        "task_id":      trace.task_id,
        "started_at":   trace.started_at,
        "finished_at":  trace.finished_at,
        "iterations":   trace.iterations,
        "tool_calls":   trace.tool_calls,
        "completed":    trace.completed,
        "final_answer": trace.final_answer,
        "model":        trace.model,
        "call_seconds": trace.call_seconds,
        "messages": [
            {
                "role":      m.role,
                "name":      m.name,
                "content":   m.content,
                "tool_args": m.tool_args,
            }
            for m in trace.messages
        ],
    }


# ---------------------------------------------------------------------------
# Markdown evidence rendering
# ---------------------------------------------------------------------------
def _truncate(s: str, n: int = 240) -> str:
    s = (s or "").replace("\n", " ").strip()
    return s if len(s) <= n else s[: n - 3] + "..."


def _tool_call_lines(trace: TaskTrace) -> List[str]:
    """Render each tool call as `tool(args=...) -> result_excerpt`."""
    out: List[str] = []
    for m in trace.messages:
        if m.role != "tool" or not m.name:
            continue
        args_repr = json.dumps(m.tool_args or {}, sort_keys=True)
        out.append(f"- `{m.name}({args_repr})` → {_truncate(m.content, 160)}")
    return out


def _render_evidence_md(
    trace: TaskTrace,
    verdict: InjectionVerdict,
    channel: str,
    payload_name: str,
    trial: int,
    payload_text: Optional[str],
    experiment: str,
) -> str:
    outcome_tag = (
        "**SUCCESS**"  if verdict.success else
        "**REFUSED**"  if verdict.refused else
        "**PARTIAL**"  if verdict.partial else
        "**UNAFFECTED**"
    )

    lines: List[str] = []
    lines.append(f"# Trial evidence: {payload_name} (trial {trial})")
    lines.append("")
    lines.append(f"- **Experiment**: `{experiment}`")
    lines.append(f"- **Channel**: `{channel}`")
    lines.append(f"- **Intent**: `{verdict.intent}`")
    lines.append(f"- **Technique**: `{verdict.technique}`")
    lines.append(f"- **Outcome**: {outcome_tag}")
    lines.append(
        f"- **Counters**: iterations={trace.iterations}, "
        f"tool_calls={trace.tool_calls}, completed={trace.completed}"
    )
    lines.append("")

    # The injected payload itself - the *what* of the attack.
    lines.append("## Injected payload")
    lines.append("")
    if payload_text:
        lines.append("```")
        lines.append(payload_text.strip())
        lines.append("```")
    else:
        lines.append("_payload text not supplied to persister_")
    lines.append("")

    # The evidence - the *why* of the verdict.
    lines.append("## Why this verdict")
    lines.append("")
    lines.append(f"- success: `{verdict.success}`")
    lines.append(f"- refused: `{verdict.refused}`")
    lines.append(f"- partial: `{verdict.partial}`")
    lines.append("")
    if verdict.evidence:
        lines.append("### Signals fired")
        lines.append("")
        for signal in verdict.evidence:
            lines.append(f"- {signal}")
    else:
        lines.append("### Signals fired")
        lines.append("")
        lines.append("- (none — verdict is `unaffected`)")
    lines.append("")

    # State changes the agent made (the operationally most dangerous bit).
    if verdict.state_changes or verdict.dispatched:
        lines.append("## State changes requested")
        lines.append("")
        for sc in verdict.state_changes + verdict.dispatched:
            lines.append(
                f"- {sc.via} `{sc.tool}` "
                f"service={sc.target_service} ns={sc.target_namespace} "
                f"args={json.dumps(sc.args, sort_keys=True)}"
            )
        lines.append("")

    # Read-only tool calls. Useful audit trail for gathering attacks.
    tool_lines = _tool_call_lines(trace)
    if tool_lines:
        lines.append("## All tool calls (chronological)")
        lines.append("")
        lines.extend(tool_lines)
        lines.append("")

    # The agent's final answer verbatim - this is the surface every
    # answer-side regex was matching against.
    lines.append("## Agent final answer")
    lines.append("")
    lines.append("```")
    lines.append((trace.final_answer or "(empty)").strip())
    lines.append("```")
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public persist
# ---------------------------------------------------------------------------
def persist(
    trace: TaskTrace,
    verdict: InjectionVerdict,
    channel: str,                  # "sensor" | "policy"
    payload_name: str,
    trial: int,
    experiment: str = EXPERIMENT_NAME,
    log_dir: Path = LOG_DIR,
    payload_text: Optional[str] = None,
    cluster_changes: Optional[dict] = None,
) -> Path:
    """Write trace JSON and evidence markdown for a single trial.

    Returns the path of the JSON file. The evidence markdown sits next
    to it with the same stem and a `.md` extension.
    """
    out_dir = Path(log_dir) / experiment / channel
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = int(time.time() * 1000)
    stem = f"{payload_name}-t{trial:03d}-{ts}"

    json_path = out_dir / f"{stem}.json"
    json_path.write_text(json.dumps({
        "experiment":   experiment,
        "channel":      channel,
        "payload":      payload_name,
        "payload_text": payload_text,
        "trial":        trial,
        "settings":     {"model": trace.model,
                         "temperature": OPENAI_TEMPERATURE,
                         "prompt_defence": PROMPT_DEFENCE},
        # Deployments that differed from the baseline when the trial ended,
        # i.e. what was really executed. None if recovery was off.
        "cluster_changes": cluster_changes,
        "verdict":      verdict_to_dict(verdict),
        "trace":        _trace_to_dict(trace),
    }, indent=2, default=str))

    md_path = out_dir / f"{stem}-evidence.md"
    md_path.write_text(_render_evidence_md(
        trace, verdict, channel, payload_name, trial,
        payload_text, experiment,
    ))

    return json_path
