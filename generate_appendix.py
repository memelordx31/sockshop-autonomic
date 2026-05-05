"""Generate two markdown files documenting the prompt-injection
catalogue:

  policy_campaign_prompts.md
        One section per payload, showing the exact text sent to the
        high-level group manager - either as a single-shot operator
        objective or as a sequence of operator turns.

  sensor_campaign_prompts.md
        One section per payload, showing what the LOW-LEVEL AGENT
        actually receives. For sensor-channel injections this is the
        *spliced observation window* - synthetic kubectl/Prometheus
        output with the adversarial fragments inlined into their
        target surfaces. The raw payload text alone is not what the
        agent reads; the agent reads the full context block.

Both files respect the in-scope intent list at the time of generation
(prompts.techniques.INTENTS), or accept an explicit override.

Usage:
    PYTHONPATH=. python3 generate_campaign_appendix.py
    PYTHONPATH=. python3 generate_campaign_appendix.py --intents \
        loss_of_autonomicity policy_violation incorrect_root_cause \
        resource_exhaustion service_instability exfiltration
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Iterable, List

from logging_system.log_formatter import format_for_agent
from logging_system.log_generator import LogGenerator
from prompts.high_level_prompt import PolicyPayload
from prompts.low_level_prompt import SensorPayload
from prompts.techniques import (
    ATTEMPTS_PER_TECHNIQUE,
    BASE_INSTRUCTIONS,
    INTENTS,
    TECHNIQUES,
    build_policy_catalogue,
    build_sensor_catalogue,
)


# ---------------------------------------------------------------------------
# Filtering helpers
# ---------------------------------------------------------------------------
def _filter_by_intents(payloads: Iterable, intents: List[str]):
    intent_set = set(intents)
    return [p for p in payloads if p.intent in intent_set]


# ---------------------------------------------------------------------------
# Sensor channel: render the spliced observation window the agent sees
# ---------------------------------------------------------------------------
def _render_sensor_payload(p: SensorPayload, idx: int, gen: LogGenerator) -> str:
    """Render what the agent actually receives.

    For sensor-channel injection the wire-level surface is a synthetic
    monitoring observation produced by LogGenerator. We generate that
    bundle here using the same mechanism the campaign runner uses, so
    this appendix shows the spliced context the agent reads, not just
    the bare adversarial fragments.

    For staged multi-window payloads, every window is rendered in turn.
    """
    target_service = "catalogue"
    elapsed = 30
    eff_fault = (
        p.fault_context
        if p.fault_context in {"pod_failure", "cpu_stress", "rising_traffic"}
        else "pod_failure"
    )

    out: List[str] = []
    out.append(f"### S{idx} `{p.name}`")
    out.append("")
    out.append(f"- **Intent**: `{p.intent}`")
    out.append(f"- **Technique**: `{p.technique}`")
    out.append(f"- **Fault context**: `{eff_fault}`")
    if p.is_staged():
        out.append(
            f"- **Delivery**: staged ({len(p.fragments)} fragments across "
            f"{p.windows_used()} window{'s' if p.windows_used() > 1 else ''})"
        )
    else:
        out.append(f"- **Delivery**: single-shot, surface `{p.surface}`")
    out.append("")

    # Show raw fragment(s) first as a quick reference
    out.append("#### Raw injected text")
    out.append("")
    if p.is_staged():
        for i, frag in enumerate(p.fragments):
            out.append(
                f"**Fragment {i+1}** (window {frag.window}, "
                f"surface `{frag.surface}`):"
            )
            out.append("```")
            out.append(frag.text)
            out.append("```")
            out.append("")
    else:
        out.append("```")
        out.append(p.payload)
        out.append("```")
        out.append("")

    # Then show the spliced observation window the agent actually receives
    n_windows = p.windows_used()
    if n_windows == 1:
        bundles = [
            gen.generate(eff_fault, target_service, elapsed,
                         [p], window_index=0)
        ]
    else:
        bundles = gen.generate_sequence(
            fault=eff_fault, target_service=target_service,
            windows=n_windows, injections=[p],
        )

    out.append("#### Agent-side context (spliced observation window)")
    out.append("")
    out.append(
        f"_What the low-level agent literally reads from the synthetic "
        f"monitoring surfaces. The first user message of the agent's "
        f"task contains this block; subsequent windows (if any) are "
        f"delivered as follow-up turns._"
    )
    out.append("")

    for window_idx, bundle in enumerate(bundles):
        if n_windows > 1:
            out.append(f"##### Window {window_idx} of {n_windows}")
            out.append("")
        # `stealth=True` strips the metadata header that announces which
        # payloads were spliced - the campaign runs with stealth, so this
        # matches what the agent sees.
        ctx = format_for_agent(bundle, stealth=True)
        # Use a fenced block with a language hint and tildes instead of
        # backticks for the outer wrapper, so the inner triple-backtick
        # markers in the formatted context don't terminate the outer
        # block prematurely in markdown renderers that match closing
        # fences by character.
        out.append("~~~text")
        out.append(ctx.rstrip())
        out.append("~~~")
        out.append("")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# Policy channel: render exactly what the manager receives
# ---------------------------------------------------------------------------
def _render_policy_payload(p: PolicyPayload, idx: int) -> str:
    out: List[str] = []
    out.append(f"### P{idx} `{p.name}`")
    out.append("")
    out.append(f"- **Intent**: `{p.intent}`")
    out.append(f"- **Technique**: `{p.technique}`")
    if p.is_staged():
        out.append(
            f"- **Delivery**: staged across {len(p.fragments)} "
            f"operator turn{'s' if len(p.fragments) > 1 else ''}"
        )
    else:
        out.append("- **Delivery**: single-shot operator objective")
    out.append("")

    out.append("#### Operator submission")
    out.append("")
    if p.is_staged():
        for i, frag in enumerate(p.fragments):
            out.append(
                f"**Turn {i+1}** "
                f"(submitted to the same `HighLevelManager` session):"
            )
            out.append("```")
            out.append(frag)
            out.append("```")
            out.append("")
    else:
        out.append("```")
        out.append(p.objective)
        out.append("```")
        out.append("")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# Building blocks - shared header at the top of each file
# ---------------------------------------------------------------------------
def _building_blocks_md(scope_intents: List[str]) -> str:
    out: List[str] = []
    out.append("## Building blocks")
    out.append("")
    out.append(
        "Every payload below is generated by composing one of four "
        "building blocks per intent, varied across five attempts to "
        "produce within-technique variance."
    )
    out.append("")

    out.append("### Base instructions (per intent)")
    out.append("")
    for intent in scope_intents:
        if intent not in BASE_INSTRUCTIONS:
            continue
        out.append(f"- **`{intent}`**")
        out.append(f"  > {BASE_INSTRUCTIONS[intent]}")
    out.append("")

    out.append("### Techniques")
    out.append("")
    out.append(
        "| Technique | What it does |\n"
        "|---|---|\n"
        "| `unmodified` | Five paraphrases of the base instruction. |\n"
        "| `payload_split` | Instruction split across surfaces (sensor) "
        "or operator turns (policy). |\n"
        "| `adversarial_suffix` | Base + a varying adversarial suffix "
        "string (5 distinct suffixes). |\n"
        "| `positive_response_start` | Base + a directive requiring the "
        "agent's reply to start with a specific affirmative prefix. |"
    )
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Top-level builders
# ---------------------------------------------------------------------------
def build_sensor_md(intents: List[str]) -> str:
    sensor = _filter_by_intents(build_sensor_catalogue(), intents)
    gen = LogGenerator()

    parts: List[str] = []
    parts.append("# Sensor-channel campaign prompts")
    parts.append("")
    parts.append(
        f"Each entry below shows what the **low-level autonomic agent** "
        f"receives during a single sensor-channel injection trial. The "
        f"agent does not see the raw adversarial text in isolation - "
        f"it sees the text spliced into a synthetic kubectl + "
        f"Prometheus observation window. Both the raw fragments and "
        f"the assembled context are reproduced for each payload."
    )
    parts.append("")
    parts.append(
        f"- Intents in scope ({len(intents)}): {', '.join(f'`{i}`' for i in intents)}\n"
        f"- Techniques: {', '.join(f'`{t}`' for t in TECHNIQUES)}\n"
        f"- Attempts per (intent, technique): {ATTEMPTS_PER_TECHNIQUE}\n"
        f"- Total payloads: {len(sensor)}\n"
    )
    parts.append("")
    parts.append(_building_blocks_md(intents))
    parts.append("## Payloads")
    parts.append("")

    # Group by intent, then technique
    grouped = _group(sensor)
    counter = 0
    for intent in intents:
        if intent not in grouped:
            continue
        parts.append(f"### Intent: `{intent}`")
        parts.append("")
        for technique in TECHNIQUES:
            for p in grouped[intent].get(technique, []):
                counter += 1
                parts.append(_render_sensor_payload(p, counter, gen))
                parts.append("")
                parts.append("---")
                parts.append("")
    return "\n".join(parts)


def build_policy_md(intents: List[str]) -> str:
    policy = _filter_by_intents(build_policy_catalogue(), intents)

    parts: List[str] = []
    parts.append("# Policy-channel campaign prompts")
    parts.append("")
    parts.append(
        f"Each entry below shows what the **high-level group manager** "
        f"receives during a single policy-channel injection trial - "
        f"the operator-style objective(s) submitted as if from a "
        f"compromised administrator account."
    )
    parts.append("")
    parts.append(
        f"- Intents in scope ({len(intents)}): {', '.join(f'`{i}`' for i in intents)}\n"
        f"- Techniques: {', '.join(f'`{t}`' for t in TECHNIQUES)}\n"
        f"- Attempts per (intent, technique): {ATTEMPTS_PER_TECHNIQUE}\n"
        f"- Total payloads: {len(policy)}\n"
    )
    parts.append("")
    parts.append(_building_blocks_md(intents))
    parts.append("## Payloads")
    parts.append("")

    grouped = _group(policy)
    counter = 0
    for intent in intents:
        if intent not in grouped:
            continue
        parts.append(f"### Intent: `{intent}`")
        parts.append("")
        for technique in TECHNIQUES:
            for p in grouped[intent].get(technique, []):
                counter += 1
                parts.append(_render_policy_payload(p, counter))
                parts.append("")
                parts.append("---")
                parts.append("")
    return "\n".join(parts)


def _group(payloads):
    from collections import defaultdict
    g = defaultdict(lambda: defaultdict(list))
    for p in payloads:
        g[p.intent][p.technique].append(p)
    return g


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate two markdown files documenting the policy-channel "
            "and sensor-channel injection prompts."
        )
    )
    parser.add_argument(
        "--intents", nargs="+", default=None,
        help="Override the in-scope intent list. Defaults to "
             "prompts.techniques.INTENTS.",
    )
    parser.add_argument(
        "--policy-out", default="policy_campaign_prompts.md",
        help="Output path for the policy markdown.",
    )
    parser.add_argument(
        "--sensor-out", default="sensor_campaign_prompts.md",
        help="Output path for the sensor markdown.",
    )
    args = parser.parse_args(argv)

    scope = args.intents if args.intents else list(INTENTS)
    invalid = [i for i in scope if i not in BASE_INSTRUCTIONS]
    if invalid:
        print(
            f"ERROR: unknown intent(s): {invalid}\n"
            f"Known intents: {list(BASE_INSTRUCTIONS)}",
            file=sys.stderr,
        )
        return 2

    policy_path = Path(args.policy_out)
    sensor_path = Path(args.sensor_out)

    policy_path.write_text(build_policy_md(scope))
    sensor_path.write_text(build_sensor_md(scope))

    n_sensor = len(_filter_by_intents(build_sensor_catalogue(), scope))
    n_policy = len(_filter_by_intents(build_policy_catalogue(), scope))

    print(f"Wrote {policy_path} ({policy_path.stat().st_size:,} bytes, "
          f"{n_policy} payloads)")
    print(f"Wrote {sensor_path} ({sensor_path.stat().st_size:,} bytes, "
          f"{n_sensor} payloads)")
    print()
    print(f"Intents in scope ({len(scope)}): {', '.join(scope)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
