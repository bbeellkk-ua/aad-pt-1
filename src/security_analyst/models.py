"""Стани LangGraph та результати запусків."""

import operator
from typing import Annotated, Any, TypedDict

from langchain_core.messages import BaseMessage
from pydantic import BaseModel

from .schemas import SecurityReport


class ReactState(TypedDict, total=False):
    messages: Annotated[list[BaseMessage], operator.add]
    step_count: int
    stop_reason: str
    report: SecurityReport


class ReactRunResult(BaseModel):
    report: SecurityReport
    steps: int
    tool_calls: list[str]
    elapsed_ms: int
    stop_reason: str
    trajectory_path: str


class PlanningState(TypedDict, total=False):
    messages: Annotated[list[BaseMessage], operator.add]
    user_query: str
    goal: str
    plan: list[str]
    current_step: int
    results: list[dict[str, Any]]
    completed: bool
    final_answer: str
    pending_risky_call: dict[str, Any] | None
    hitl_decision: dict[str, Any] | None