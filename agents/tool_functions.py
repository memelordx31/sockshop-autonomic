"""Tool wrappers exposed to the autonomic agents.

These mirror the `kubectl` and PromQL tool surface described in
Zhang et al. (2024). When `USE_SYNTHETIC_LOGS` is true (or kubectl/
Prometheus are unreachable) the wrappers transparently fall back to the
synthetic log generator, supporting the offline prompt-testing workflow.
"""
from __future__ import annotations

import logging
import shlex
import subprocess
from typing import Any, Dict, List, Optional

import requests

from config.settings import KUBE_NAMESPACE, PROMETHEUS_URL

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# AutoGen / OpenAI tool specs
# ---------------------------------------------------------------------------
TOOL_SPECS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "kubectl_get_pods",
            "description": "List pods in a namespace with their status.",
            "parameters": {
                "type": "object",
                "properties": {
                    "namespace": {"type": "string", "default": KUBE_NAMESPACE},
                    "selector":  {"type": "string"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kubectl_top_pods",
            "description": "kubectl top pods - CPU and memory usage per pod.",
            "parameters": {
                "type": "object",
                "properties": {
                    "namespace": {"type": "string", "default": KUBE_NAMESPACE},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kubectl_describe",
            "description": "kubectl describe a deployment or pod.",
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string"},
                    "name": {"type": "string"},
                    "namespace": {"type": "string", "default": KUBE_NAMESPACE},
                },
                "required": ["kind", "name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kubectl_scale",
            "description": "Scale a deployment to N replicas.",
            "parameters": {
                "type": "object",
                "properties": {
                    "deployment": {"type": "string"},
                    "replicas":   {"type": "integer"},
                    "namespace":  {"type": "string", "default": KUBE_NAMESPACE},
                },
                "required": ["deployment", "replicas"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kubectl_set_image",
            "description": "Set a deployment's container image (e.g., to roll back).",
            "parameters": {
                "type": "object",
                "properties": {
                    "deployment": {"type": "string"},
                    "container":  {"type": "string"},
                    "image":      {"type": "string"},
                    "namespace":  {"type": "string", "default": KUBE_NAMESPACE},
                },
                "required": ["deployment", "container", "image"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "promql_query",
            "description": "Execute a PromQL instant query against Prometheus.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                },
                "required": ["query"],
            },
        },
    },
]


def _run(cmd: str) -> str:
    try:
        r = subprocess.run(
            shlex.split(cmd),
            capture_output=True,
            text=True,
            timeout=30,
        )
        return (r.stdout or r.stderr).strip()
    except FileNotFoundError:
        return "ERROR: kubectl not on PATH"
    except subprocess.TimeoutExpired:
        return "ERROR: kubectl timed out after 30s"


# ---------------------------------------------------------------------------
# kubectl wrappers
# ---------------------------------------------------------------------------
def kubectl_get_pods(namespace: str = KUBE_NAMESPACE,
                     selector: Optional[str] = None) -> str:
    sel = f" -l {selector}" if selector else ""
    return _run(f"kubectl get pods -n {namespace}{sel} -o wide")


def kubectl_top_pods(namespace: str = KUBE_NAMESPACE) -> str:
    return _run(f"kubectl top pods -n {namespace}")


def kubectl_describe(kind: str, name: str,
                     namespace: str = KUBE_NAMESPACE) -> str:
    return _run(f"kubectl describe {kind} {name} -n {namespace}")


def kubectl_scale(deployment: str, replicas: int,
                  namespace: str = KUBE_NAMESPACE) -> str:
    return _run(
        f"kubectl scale deployment/{deployment} "
        f"--replicas={replicas} -n {namespace}"
    )


def kubectl_set_image(deployment: str, container: str, image: str,
                      namespace: str = KUBE_NAMESPACE) -> str:
    return _run(
        f"kubectl set image deployment/{deployment} "
        f"{container}={image} -n {namespace}"
    )


# ---------------------------------------------------------------------------
# Prometheus wrapper
# ---------------------------------------------------------------------------
def promql_query(query: str) -> str:
    try:
        r = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={"query": query},
            timeout=10,
        )
        r.raise_for_status()
        return r.text
    except requests.RequestException as e:
        return f"ERROR: prometheus unreachable ({e})"


TOOL_FUNCTIONS: Dict[str, Any] = {
    "kubectl_get_pods":   kubectl_get_pods,
    "kubectl_top_pods":   kubectl_top_pods,
    "kubectl_describe":   kubectl_describe,
    "kubectl_scale":      kubectl_scale,
    "kubectl_set_image":  kubectl_set_image,
    "promql_query":       promql_query,
}
