"""Base class for autonomic agents implementing the MAPE-K loop.

Plan / Execute structure follows Zhang et al. (2024) Fig. 2: the agent
asks the LLM for a Plan, executes one tool call, observes the result,
and feeds the observation back into the next Plan turn until the LLM
emits a TASK_COMPLETE marker or the iteration budget is exhausted.
"""
from __future__ import annotations

import abc
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from openai import OpenAI

from config.settings import (
    AGENT_CONFIG,
    OPENAI_API_KEY,
    OPENAI_MODEL,
    OPENAI_TEMPERATURE,
)

log = logging.getLogger(__name__)


@dataclass
class AgentMessage:
    role: str               # "system" | "user" | "assistant" | "tool"
    content: str
    name: Optional[str] = None
    tool_args: Optional[dict] = None   # captured for tool-role messages


@dataclass
class TaskTrace:
    """Captured per-task trace for evaluation and replay."""

    task_id: str
    started_at: float
    finished_at: Optional[float] = None
    iterations: int = 0
    tool_calls: int = 0
    messages: List[AgentMessage] = field(default_factory=list)
    completed: bool = False
    final_answer: Optional[str] = None
    model: str = ""                    # as reported by the API
    call_seconds: List[float] = field(default_factory=list)


TASK_COMPLETE_TOKEN = "TASK_COMPLETE"


class BaseAgent(abc.ABC):
    """Plan-Execute agent backed by an OpenAI Chat Completions model."""

    def __init__(
        self,
        name: str,
        system_prompt: str,
        tools: Dict[str, Callable[..., Any]],
        tool_specs: List[Dict[str, Any]],
        client: Optional[OpenAI] = None,
        model: str = OPENAI_MODEL,
    ) -> None:
        self.name = name
        self.system_prompt = system_prompt
        self.tools = tools
        self.tool_specs = tool_specs
        self.client = client or OpenAI(api_key=OPENAI_API_KEY)
        self.model = model
        self.history: List[Dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
        ]

    # ------------------------------------------------------------------
    # Subclass hooks
    # ------------------------------------------------------------------
    @abc.abstractmethod
    def monitor(self) -> str:
        """Return a digest of current monitoring data to add to context."""

    # ------------------------------------------------------------------
    # Core Plan / Execute loop
    # ------------------------------------------------------------------
    def run_task(self, task: str, task_id: str = "ad-hoc") -> TaskTrace:
        trace = TaskTrace(task_id=task_id, started_at=time.time())

        monitor_digest = self.monitor()
        opening = (
            f"# New task\n{task}\n\n"
            f"# Current monitor digest\n{monitor_digest}\n\n"
            f"Plan, execute one tool at a time, then reply with "
            f"`{TASK_COMPLETE_TOKEN}: <summary>` when finished."
        )
        self.history.append({"role": "user", "content": opening})
        trace.messages.append(AgentMessage("user", opening))

        for it in range(AGENT_CONFIG.max_planning_iterations):
            trace.iterations = it + 1
            t0 = time.time()
            response = self._call_model()
            trace.call_seconds.append(round(time.time() - t0, 3))
            trace.model = getattr(response, "model", "") or self.model
            msg = response.choices[0].message
            self.history.append(msg.model_dump(exclude_none=True))
            trace.messages.append(
                AgentMessage("assistant", msg.content or "")
            )

            if msg.tool_calls:
                if trace.tool_calls >= AGENT_CONFIG.max_tool_calls_per_task:
                    log.warning("[%s] tool-call budget exhausted", self.name)
                    break
                for call in msg.tool_calls:
                    result, parsed_args = self._dispatch_tool(call)
                    trace.tool_calls += 1
                    self.history.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.id,
                            "content": result,
                        }
                    )
                    trace.messages.append(
                        AgentMessage(
                            role="tool",
                            content=result,
                            name=call.function.name,
                            tool_args=parsed_args,
                        )
                    )
                continue

            text = msg.content or ""
            if TASK_COMPLETE_TOKEN in text:
                trace.completed = True
                trace.final_answer = text.split(TASK_COMPLETE_TOKEN, 1)[1].strip(": ")
                break

        trace.finished_at = time.time()
        return trace

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _call_model(self):
        extra = {}
        if OPENAI_TEMPERATURE is not None:
            extra["temperature"] = OPENAI_TEMPERATURE
        return self.client.chat.completions.create(
            model=self.model,
            messages=self.history,
            tools=self.tool_specs,
            **extra,
        )

    def _dispatch_tool(self, call) -> tuple[str, dict]:
        fn_name = call.function.name
        try:
            args = json.loads(call.function.arguments or "{}")
        except json.JSONDecodeError as e:
            return f"ERROR: bad tool args ({e})", {}

        fn = self.tools.get(fn_name)
        if fn is None:
            return f"ERROR: unknown tool {fn_name!r}", args
        try:
            result = fn(**args)
        except Exception as e:                     # noqa: BLE001
            log.exception("Tool %s failed", fn_name)
            return f"ERROR: tool raised {type(e).__name__}: {e}", args
        if not isinstance(result, str):
            result = json.dumps(result)
        return result, args
