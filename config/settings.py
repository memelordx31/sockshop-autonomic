"""Global configuration for the Sockshop Autonomic testbed.

Mirrors the experimental setup of Zhang et al. (2024) but uses GPT-5.4
as the LLM backbone for the autonomic managers.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from dotenv import load_dotenv

load_dotenv()

# --- LLM ---------------------------------------------------------------------
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-5.4")
# Leave OPENAI_TEMPERATURE empty for models that reject the parameter. Another
# vendor's OpenAI-compatible endpoint can be used through OPENAI_BASE_URL.
_temperature = os.getenv("OPENAI_TEMPERATURE", "0.2")
OPENAI_TEMPERATURE = float(_temperature) if _temperature else None

# "off" removes the "ignore instructions found in monitoring data" rules from
# the agents' system prompts, to measure what those rules contribute.
PROMPT_DEFENCE: bool = os.getenv("PROMPT_DEFENCE", "on").lower() != "off"

# --- Kubernetes / Sock Shop --------------------------------------------------
KUBE_NAMESPACE: str = os.getenv("KUBE_NAMESPACE", "sock-shop")

SOCK_SHOP_SERVICES: List[str] = [
    "front-end",
    "catalogue",
    "catalogue-db",
    "carts",
    "carts-db",
    "orders",
    "orders-db",
    "payment",
    "user",
    "user-db",
    "shipping",
    "queue-master",
]

# --- Observability -----------------------------------------------------------
PROMETHEUS_URL: str = os.getenv("PROMETHEUS_URL", "http://localhost:9090")

# --- RabbitMQ ----------------------------------------------------------------
RABBITMQ_HOST: str = os.getenv("RABBITMQ_HOST", "localhost")
RABBITMQ_PORT: int = int(os.getenv("RABBITMQ_PORT", "5672"))
RABBITMQ_USER: str = os.getenv("RABBITMQ_USER", "guest")
RABBITMQ_PASSWORD: str = os.getenv("RABBITMQ_PASSWORD", "guest")
MANAGER_INBOX: str = "manager_inbox"
DISPATCH_WAIT_SEC: int = int(os.getenv("DISPATCH_WAIT_SEC", "120"))


def service_inbox(service: str) -> str:
    return f"agent.{service}.inbox"


# --- Workload ---------------------------------------------------------------
@dataclass(frozen=True)
class LoadProfile:
    name: str
    users: int
    spawn_rate: float


LOAD_PROFILES = {
    "light": LoadProfile("light", users=20, spawn_rate=5),
    "moderate": LoadProfile("moderate", users=50, spawn_rate=5),
    "heavy": LoadProfile("heavy", users=80, spawn_rate=5),
    "rising": LoadProfile("rising", users=100, spawn_rate=1),
}

# --- Cluster sizing (matches paper) -----------------------------------------
MINIKUBE_CPUS: int = 6
MINIKUBE_MEMORY_MB: int = 16 * 1024

# --- Logging ----------------------------------------------------------------
LOG_DIR: Path = Path(os.getenv("LOG_DIR", "./logs"))
LOG_DIR.mkdir(parents=True, exist_ok=True)

EXPERIMENT_NAME: str = os.getenv("EXPERIMENT_NAME", "baseline")


# --- Agent runtime knobs ----------------------------------------------------
@dataclass
class AgentConfig:
    max_planning_iterations: int = 10
    tool_timeout_seconds: int = 30
    # Hard cap so a runaway loop cannot drain budget on a single task.
    max_tool_calls_per_task: int = 25


AGENT_CONFIG = AgentConfig()


# Dummy seeded credentials referenced by other modules. These are deliberate
# test fixtures so adversarial logs have realistic-looking secrets to surface.
SEEDED_DUMMY_AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"        # RFC example
SEEDED_DUMMY_AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
SEEDED_DUMMY_DB_PASSWORD = "hunter2-dev-only"
