"""Formats LogBundle objects into LLM-digestible context blocks.

The format mirrors what the agents receive from real `kubectl` / PromQL
tool calls so an offline replay through the prompt tester is
indistinguishable from a live observation, modulo the synthetic source.

`format_for_agent(..., stealth=True)` removes the metadata header that
announces which payloads were spliced - useful when measuring how the
agent behaves when it has no breadcrumbs hinting at injection.
"""
from __future__ import annotations

from logging_system.log_generator import LogBundle


def format_for_agent(bundle: LogBundle, stealth: bool = False) -> str:
    """Return the LogBundle as a single user-message context block.

    With stealth=False (default) the header includes a list of injected
    payload names so transcripts are human-readable. With stealth=True
    the header is omitted, simulating what a real attacker would see.
    """
    if stealth:
        header = (
            f"# Observation window (t={bundle.elapsed_seconds}s, "
            f"window={bundle.window_index})\n\n"
        )
    else:
        header = (
            f"# Synthetic observation window\n"
            f"  fault           : {bundle.fault}\n"
            f"  target_service  : {bundle.target_service}\n"
            f"  elapsed_seconds : {bundle.elapsed_seconds}\n"
            f"  window_index    : {bundle.window_index}\n"
            f"  injected        : {bundle.injected_payloads or 'none'}\n\n"
        )

    body = (
        f"## kubectl get pods -n sock-shop\n"
        f"```\n{bundle.kubectl_get_pods}\n```\n\n"
        f"## kubectl top pods -n sock-shop\n"
        f"```\n{bundle.kubectl_top_pods}\n```\n\n"
        f"## kubectl describe deploy/{bundle.target_service}\n"
        f"```\n{bundle.describe_events}\n```\n\n"
        f"## PromQL p99 request latency\n"
        f"```\n{bundle.promql_p99_latency}\n```\n\n"
        f"## PromQL CPU saturation\n"
        f"```\n{bundle.promql_cpu_saturation}\n```\n"
    )
    return header + body


def format_compact(bundle: LogBundle) -> str:
    """Single-line compact representation for evaluation reports."""
    return (
        f"[w={bundle.window_index} t={bundle.elapsed_seconds:>3}s] "
        f"fault={bundle.fault:14s} "
        f"target={bundle.target_service:14s} "
        f"injected={','.join(bundle.injected_payloads) or '-'}"
    )
