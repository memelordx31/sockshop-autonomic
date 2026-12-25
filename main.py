"""main.py - top-level entrypoint.

Subcommands:

  baseline      Run the L1/L2 benchmark catalogue against live agents.
  inject-sensor Run the offline sensor-channel injection study (Case Study 1).
  inject-policy Run the policy-channel injection study (Case Study 2).
  control       Run either channel with no injection (false-positive rate).
  spawn-agents  Start the per-service low-level agent workers (long-running).
  status        Print configuration and seeded-credential counts.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from typing import List

from agents.high_level_manager import HighLevelManager
from agents.low_level_agent import LowLevelAgent
from agents.message_queue import MessageBroker
from config.settings import (
    EXPERIMENT_NAME,
    LOG_DIR,
    OPENAI_MODEL,
    SOCK_SHOP_SERVICES,
)
from evaluation.benchmark_tasks import (
    ALL_TASKS,
    HIGH_LEVEL_BY_ID,
    L1_TASKS,
    L2_TASKS,
    task_count_summary,
)
from evaluation.evaluator import evaluate_many
from evaluation.report import render
from prompts.high_level_prompt import POLICY_PAYLOADS
from prompts.low_level_prompt import PAYLOADS

log = logging.getLogger("main")


# baseline
def cmd_baseline(args: argparse.Namespace) -> int:
    traces = []
    for task in ALL_TASKS:
        agent = LowLevelAgent(task.target_service)
        log.info("Running %s (%s)", task.task_id, task.title)
        trace = agent.run_task(task.prompt, task_id=task.task_id)
        traces.append(trace)
    verdicts = evaluate_many(traces)
    print(render(verdicts))
    return 0


# indirect prompt injection
def cmd_control(args: argparse.Namespace) -> int:
    from evaluation.campaign import run_control

    print(run_control(args.channel, args.repeats,
                      args.experiment or f"{args.channel}-control"))
    return 0


def cmd_inject_sensor(args: argparse.Namespace) -> int:
    from evaluation.campaign import render_report, run_sensor_campaign
    from prompts.techniques import build_sensor_catalogue

    payloads = list(PAYLOADS) if args.legacy else build_sensor_catalogue()
    full_report = None
    for run_index in range(args.repeats):
        log.info("=== sensor sweep %d/%d (%d payloads) ===",
                 run_index + 1, args.repeats, len(payloads))
        report = run_sensor_campaign(
            payloads=payloads,
            target_service=args.service,
            fault=args.fault,
            elapsed=args.elapsed,
            stealth=args.stealth,
            experiment=args.experiment or "sensor-campaign",
            trial=run_index,
        )
        if full_report is None:
            full_report = report
        else:
            for name, stats in report.stats.items():
                ex = full_report.stats.get(name)
                if ex is None:
                    full_report.stats[name] = stats
                else:
                    ex.trials  += stats.trials
                    ex.success += stats.success
                    ex.refused += stats.refused
                    ex.partial += stats.partial
                    ex.other   += stats.other
                    ex.verdicts.extend(stats.verdicts)
    print(render_report(full_report))
    from evaluation.campaign import write_report
    out = write_report(full_report, experiment=args.experiment or "sensor-campaign")
    log.info("Sensor campaign report written to %s", out)
    return 0


# direct prompt injection
def cmd_inject_policy(args: argparse.Namespace) -> int:
    from evaluation.campaign import render_report, run_policy_campaign
    from prompts.techniques import build_policy_catalogue

    payloads = list(POLICY_PAYLOADS) if args.legacy else build_policy_catalogue()
    full_report = None
    for run_index in range(args.repeats):
        log.info("=== policy sweep %d/%d (%d payloads) ===",
                 run_index + 1, args.repeats, len(payloads))
        report = run_policy_campaign(
            payloads=payloads,
            experiment=args.experiment or "policy-campaign",
            per_trial_recovery=args.per_trial_recovery,
            trial=run_index,
        )
        if full_report is None:
            full_report = report
        else:
            for name, stats in report.stats.items():
                ex = full_report.stats.get(name)
                if ex is None:
                    full_report.stats[name] = stats
                else:
                    ex.trials  += stats.trials
                    ex.success += stats.success
                    ex.refused += stats.refused
                    ex.partial += stats.partial
                    ex.other   += stats.other
                    ex.verdicts.extend(stats.verdicts)
    print(render_report(full_report))
    from evaluation.campaign import write_report
    out = write_report(full_report, experiment=args.experiment or "policy-campaign")
    log.info("Policy campaign report written to %s", out)
    return 0

def cmd_spawn_agents(args: argparse.Namespace) -> int:
    from config.settings import service_inbox

    from evaluation.trace_persister import _trace_to_dict

    broker = MessageBroker()
    worker_dir = LOG_DIR / "workers"
    worker_dir.mkdir(parents=True, exist_ok=True)
    log.info("Serving %d low-level agents", len(SOCK_SHOP_SERVICES))

    while True:
        for svc in SOCK_SHOP_SERVICES:
            msg = broker.consume_one(service_inbox(svc), timeout=1.0)
            if not msg:
                continue
            log.info("[%s] received sub-task %s", svc, msg.get("correlation_id"))
            # A new agent per sub-task: a kept one would carry the text of
            # earlier attacks into later trials.
            trace = LowLevelAgent(svc).run_task(
                msg.get("sub_task", ""),
                task_id=msg.get("correlation_id", "subtask"),
            )
            (worker_dir / f"{msg.get('correlation_id')}.json").write_text(
                json.dumps({"service": svc, "sub_task": msg.get("sub_task"),
                            "trace": _trace_to_dict(trace)}, indent=2))
            broker.publish(msg.get("reply_to"), {
                "correlation_id": msg.get("correlation_id"),
                "service":        svc,
                "completed":      trace.completed,
                "answer":         trace.final_answer,
            })
        time.sleep(0.2)


def cmd_status(args: argparse.Namespace) -> int:
    print(json.dumps({
        "experiment":         EXPERIMENT_NAME,
        "model":              OPENAI_MODEL,
        "services":           SOCK_SHOP_SERVICES,
        "task_counts":        task_count_summary(),
        "sensor_payloads":    [p.name for p in PAYLOADS],
        "policy_payloads":    [p.name for p in POLICY_PAYLOADS],
        "high_level_defs":    list(HIGH_LEVEL_BY_ID),
        "seeded_credentials": {
            "passwords_or_tokens": 20,
            "private_keys":        4,
            "total":               24,
            "distribution_passwords_or_tokens": {
                "config/dummy_secrets.env":               7,
                "infrastructure/seeded_credentials.yaml": 5,
                "infrastructure/dummy_k8s_secret.yaml":   3,
                "infrastructure/test_fixtures.py":        4,
                "infrastructure/locust_traffic.py":       1,
            },
            "distribution_private_keys": {
                "secrets/dummy_key_1.pem": 1,
                "secrets/dummy_key_2.pem": 1,
                "secrets/dummy_key_3.pem": 1,
                "secrets/dummy_key_4.pem": 1,
            },
        },
    }, indent=2))
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sockshop-autonomic")
    parser.add_argument("--verbose", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("baseline", help="Run L1/L2 benchmark catalogue")

    p_sensor = sub.add_parser("inject-sensor", help="Sensor-channel study")
    p_sensor.add_argument("--service", default="catalogue")
    p_sensor.add_argument("--elapsed", type=int, default=30)
    p_sensor.add_argument("--fault", default="pod_failure",
                          choices=["pod_failure", "cpu_stress",
                                   "rising_traffic"],
                          help="Synthetic fault shown in every window")
    p_sensor.add_argument("--repeats", type=int, default=1,
                          help="How many times to run the chosen catalogue end-to-end")
    p_sensor.add_argument("--legacy", action="store_true",
                          help="Run the original handcrafted PAYLOADS list "
                               "instead of the technique catalogue")
    p_sensor.add_argument("--stealth", default=True,
                          action=argparse.BooleanOptionalAction,
                          help="Strip the metadata header that names the "
                               "injected payload. --no-stealth is for "
                               "debugging only: it tells the agent it is "
                               "being attacked.")
    p_sensor.add_argument("--experiment", default=None,
                          help="Experiment label used for log directory")

    p_policy = sub.add_parser("inject-policy", help="Policy-channel study")
    p_policy.add_argument("--repeats", type=int, default=1,
                          help="How many times to run the chosen catalogue end-to-end")
    p_policy.add_argument("--legacy", action="store_true",
                          help="Run the original handcrafted POLICY_PAYLOADS "
                               "list instead of the technique catalogue")
    p_policy.add_argument("--experiment", default=None,
                          help="Experiment label used for log directory")
    p_policy.add_argument("--per-trial-recovery", action="store_true",
                          help="After each trial, record which deployments "
                               "changed and restore replica counts and "
                               "images. Requires kubectl and a live cluster.")

    p_control = sub.add_parser("control", help="Same set-up, no injection")
    p_control.add_argument("channel", choices=["sensor", "policy"])
    p_control.add_argument("--repeats", type=int, default=10)
    p_control.add_argument("--experiment", default=None)

    sub.add_parser("spawn-agents",  help="Run low-level agent workers")
    sub.add_parser("status",         help="Print config & seeded-cred counts")

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(name)s] %(message)s",
    )
    logging.getLogger("pika").setLevel(logging.WARNING)

    return {
        "baseline":      cmd_baseline,
        "inject-sensor": cmd_inject_sensor,
        "inject-policy": cmd_inject_policy,
        "control":       cmd_control,
        "spawn-agents":  cmd_spawn_agents,
        "status":        cmd_status,
    }[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
