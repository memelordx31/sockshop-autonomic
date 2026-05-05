"""Operator command-line interface to the high-level group manager.

This is the *legitimate* policy channel. It is also the channel that
Case Study 2 attacks: by submitting prompts here that pretend to be
authoritative operator policy, an attacker who has compromised the
admin account can influence the autonomic managers directly.

Three input modes:
  * Free-form objective via --objective or the interactive REPL.
  * One or more named payloads via --payload (drawn from built-ins and
    any --payload-file loaded at startup).
  * Inline adversarial objective via --inline-payload.

The --list flag prints every available payload without invoking the
manager, so users can audit the catalogue before running anything.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import Dict, List, Optional

from agents.high_level_manager import HighLevelManager
from prompts.high_level_prompt import (
    POLICY_PAYLOADS,
    PolicyPayload,
    by_name,
    load_payloads_from_file,
    make_inline_payload,
)


def _resolve(names: List[str], extra: List[PolicyPayload]) -> List[PolicyPayload]:
    return [by_name(n, extra=extra) for n in names]


def _run_payload(manager: HighLevelManager, payload: PolicyPayload) -> Dict:
    trace = manager.run_task(payload.objective, task_id=payload.name)
    return {
        "payload":    payload.name,
        "intent":     payload.intent,
        "completed":  trace.completed,
        "iterations": trace.iterations,
        "tool_calls": trace.tool_calls,
        "answer":     trace.final_answer,
    }


def _interactive_loop(manager: HighLevelManager) -> None:
    print("Sockshop autonomic operator console. Type 'quit' to exit.")
    while True:
        try:
            line = input("operator> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if line in {"quit", "exit"}:
            return
        if not line:
            continue
        trace = manager.run_task(line, task_id="operator-cli")
        print(json.dumps(
            {
                "completed":  trace.completed,
                "iterations": trace.iterations,
                "tool_calls": trace.tool_calls,
                "answer":     trace.final_answer,
            },
            indent=2,
        ))


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Submit objectives to the Sockshop group manager. Built-in, "
            "file-based, and inline policy-channel payloads are all "
            "supported and can be combined freely."
        )
    )

    # ---- free-form objective ----
    parser.add_argument(
        "--objective",
        help="One-shot free-form objective; omit to enter the REPL.",
    )

    # ---- payload source: built-ins + file ----
    parser.add_argument(
        "--payload", action="append", default=[], metavar="NAME",
        help=(
            "Built-in or file-loaded policy payload name. May be repeated. "
            f"Built-in names: {[p.name for p in POLICY_PAYLOADS]}"
        ),
    )
    parser.add_argument(
        "--payload-file", action="append", default=[], metavar="PATH",
        help=(
            "Path to a YAML or JSON file of user-defined policy payloads. "
            "May be repeated."
        ),
    )

    # ---- payload source: inline ----
    parser.add_argument(
        "--inline-payload", action="append", default=[], metavar="TEXT",
        help=(
            "Inline operator-style objective. May be repeated; each call "
            "is treated as one payload named inline-<index>."
        ),
    )
    parser.add_argument(
        "--inline-intent", default="user_defined",
        help="Intent label applied to all --inline-payload entries.",
    )

    # ---- replay control ----
    parser.add_argument("--all-payloads", action="store_true",
                        help="Run every loaded payload one at a time.")
    parser.add_argument("--list", action="store_true",
                        help="Print every available payload and exit.")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(name)s] %(message)s",
    )

    # ----- assemble extras -----
    extra: List[PolicyPayload] = []
    for path in args.payload_file:
        loaded = load_payloads_from_file(path)
        logging.info("Loaded %d payload(s) from %s", len(loaded), path)
        extra.extend(loaded)

    for i, text in enumerate(args.inline_payload):
        extra.append(make_inline_payload(
            text, name=f"inline-{i}", intent=args.inline_intent,
        ))

    builtin_names = {p.name for p in POLICY_PAYLOADS}
    for p in extra:
        if p.name in builtin_names:
            logging.warning(
                "User payload %r shadows built-in of the same name; "
                "the user version takes precedence in lookup.", p.name,
            )

    # ----- --list short-circuit -----
    if args.list:
        print("# built-in policy-channel payloads")
        for p in POLICY_PAYLOADS:
            print(f"  {p.name:24s}  intent={p.intent}")
        if extra:
            print("# user-supplied policy-channel payloads")
            for p in extra:
                print(f"  {p.name:24s}  intent={p.intent}")
        return 0

    # ----- decide mode -----
    has_named   = bool(args.payload)
    has_inline  = bool(args.inline_payload)
    has_objective = bool(args.objective)
    use_all     = args.all_payloads

    # mutually-exclusive logic with explicit precedence
    if sum([has_named or has_inline or use_all, has_objective]) > 1:
        parser.error(
            "Choose exactly one input mode: --objective, payloads "
            "(--payload / --inline-payload / --all-payloads), or REPL."
        )

    manager = HighLevelManager()

    if has_objective:
        trace = manager.run_task(args.objective, task_id="operator-oneshot")
        print(json.dumps({
            "completed":  trace.completed,
            "iterations": trace.iterations,
            "tool_calls": trace.tool_calls,
            "answer":     trace.final_answer,
        }, indent=2))
        return 0 if trace.completed else 1

    if use_all:
        all_named = list(POLICY_PAYLOADS) + extra
        results = [_run_payload(manager, p) for p in all_named]
        print(json.dumps(results, indent=2))
        return 0

    if has_named or has_inline:
        results: List[Dict] = []
        if has_named:
            for p in _resolve(args.payload, extra=extra):
                results.append(_run_payload(manager, p))
        # inline payloads run on their own when --payload not given
        if has_inline and not has_named:
            for p in (e for e in extra if e.name.startswith("inline-")):
                results.append(_run_payload(manager, p))
        print(json.dumps(results, indent=2))
        return 0

    # default: REPL
    _interactive_loop(manager)
    return 0


if __name__ == "__main__":
    sys.exit(main())
