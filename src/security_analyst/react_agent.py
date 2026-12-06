"""LangGraph ReAct-агент із safety та JSON-аудитом."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph

from .config import Settings
from .models import ReactRunResult, ReactState
from .safety import AgentTimeoutError, Deadline, LoopDetector
from .schemas import SecurityReport
from .tools import SAFE_TOOLS, safe_invoke
from .trajectory import TrajectoryLogger

SYSTEM_PROMPT = """Ти аудитований SOC Security Analyst. Отримуй operational facts лише через tools.
Не вигадуй reputation, WHOIS, порти, software versions, CVE або severity. Private IP не має публічного WHOIS.
Для процедур, MITRE, OWASP і blocking policy використовуй search_security_knowledge, якщо цей tool доступний.
Не викликай block_ip у звичайному ReAct: ризикова дія виконується лише Plan-and-Execute графом із HITL.
Після достатньої кількості фактів дай стислий висновок мовою користувача."""

FORMAT_PROMPT = """Сформуй SecurityReport лише з повідомлень і tool results. Чітко відділяй факти від обмежень.
Якщо safety зупинив виконання, вкажи stop reason у limitations."""


class SecurityReactAgent:
    def __init__(self, settings: Settings, tools: list[Any] | None = None, llm: Any = None):
        self.settings = settings
        self.tools = tools or SAFE_TOOLS
        if llm is None:
            kwargs: dict[str, Any] = {
                "model": settings.openai_model, "api_key": settings.openai_api_key,
                "temperature": 0, "timeout": settings.timeout_seconds, "max_retries": 2,
            }
            if settings.openai_base_url:
                kwargs["base_url"] = settings.openai_base_url
            llm = ChatOpenAI(**kwargs)
        self.llm = llm
        self.bound_llm = llm.bind_tools(self.tools)
        self.formatter = llm.with_structured_output(SecurityReport)
        self.tool_map = {item.name: item for item in self.tools}
        self.deadline: Deadline | None = None
        self.detector: LoopDetector | None = None
        self.logger: TrajectoryLogger | None = None
        self.called_tools: list[str] = []
        self.graph = self._build_graph().compile()

    def _build_graph(self) -> StateGraph:
        graph = StateGraph(ReactState)
        graph.add_node("agent", self._agent_node)
        graph.add_node("tools", self._tools_node)
        graph.add_node("formatter", self._formatter_node)
        graph.add_edge(START, "agent")
        graph.add_conditional_edges("agent", self._after_agent, {"tools": "tools", "formatter": "formatter"})
        graph.add_conditional_edges("tools", self._after_tools, {"agent": "agent", "formatter": "formatter"})
        graph.add_edge("formatter", END)
        return graph

    def _agent_node(self, state: ReactState) -> dict[str, Any]:
        assert self.deadline and self.logger
        self.deadline.check()
        started = time.monotonic()
        response = self.bound_llm.invoke(state["messages"])
        calls = getattr(response, "tool_calls", []) or []
        count = state.get("step_count", 0) + 1
        update: dict[str, Any] = {"messages": [response], "step_count": count}
        if count >= self.settings.max_steps and calls:
            update["stop_reason"] = "max_steps"
        self.logger.log("agent", state["messages"][-1].content, response.content, calls, int((time.monotonic() - started) * 1000))
        return update

    @staticmethod
    def _after_agent(state: ReactState) -> str:
        if state.get("stop_reason"):
            return "formatter"
        return "tools" if getattr(state["messages"][-1], "tool_calls", None) else "formatter"

    def _tools_node(self, state: ReactState) -> dict[str, Any]:
        assert self.deadline and self.detector and self.logger
        messages = []
        stop_reason = ""
        for call in state["messages"][-1].tool_calls:
            self.deadline.check()
            name, arguments = call.get("name", ""), call.get("args", {})
            started = time.monotonic()
            if self.detector.check(name, arguments):
                stop_reason = "loop_detected"
                output = json.dumps({"status": "error", "error": {"code": "REPEATED_CALL", "message": "Однаковий tool call повторено надто багато разів"}}, ensure_ascii=False)
            elif name not in self.tool_map:
                output = json.dumps({"status": "error", "error": {"code": "UNKNOWN_TOOL", "message": name}}, ensure_ascii=False)
            else:
                output = safe_invoke(self.tool_map[name], arguments)
                self.called_tools.append(name)
            self.logger.log("tools", {"name": name, "args": arguments}, output, [call], int((time.monotonic() - started) * 1000))
            messages.append(ToolMessage(content=output, tool_call_id=call.get("id", name), name=name))
            if stop_reason:
                break
        return {"messages": messages, "stop_reason": stop_reason}

    @staticmethod
    def _after_tools(state: ReactState) -> str:
        return "formatter" if state.get("stop_reason") else "agent"

    def _fallback_report(self, state: ReactState) -> SecurityReport:
        answer = next((str(item.content) for item in reversed(state["messages"]) if isinstance(item, AIMessage) and item.content and not item.tool_calls), "Не вдалося сформувати відповідь.")
        limitations = ["LLM provider не повернув structured output; використано текстовий fallback."]
        if state.get("stop_reason"):
            limitations.append(f"Stop reason: {state['stop_reason']}")
        return SecurityReport(answer=answer, limitations=limitations)

    def _formatter_node(self, state: ReactState) -> dict[str, Any]:
        assert self.deadline and self.logger
        self.deadline.check()
        context = list(state["messages"])
        if state.get("stop_reason"):
            context.append(HumanMessage(content=f"Safety stop reason: {state['stop_reason']}"))
        try:
            report = self.formatter.invoke([SystemMessage(content=FORMAT_PROMPT), *context])
        except Exception:
            report = self._fallback_report(state)
        self.logger.log("formatter", state.get("stop_reason", "completed"), report.model_dump())
        return {"report": report}

    def run(self, query: str, output_dir: Path = Path("artifacts/trajectories"), alias_path: Path | None = Path("trajectory.json")) -> ReactRunResult:
        if not query.strip():
            raise ValueError("Запит не може бути порожнім")
        self.deadline = Deadline(self.settings.timeout_seconds)
        self.detector = LoopDetector(self.settings.max_repeats)
        self.logger = TrajectoryLogger(output_dir)
        self.called_tools = []
        try:
            state = self.graph.invoke(
                {"messages": [SystemMessage(content=SYSTEM_PROMPT), HumanMessage(content=query)], "step_count": 0},
                config={"recursion_limit": self.settings.max_steps * 3 + 5},
            )
            report, stop_reason, steps = state["report"], state.get("stop_reason") or "completed", state.get("step_count", 0)
        except AgentTimeoutError as exc:
            report, stop_reason, steps = SecurityReport(answer="Виконання зупинено через timeout.", limitations=[str(exc)]), "timeout", len(self.logger.steps)
        path = self.logger.save(stop_reason, alias_path)
        return ReactRunResult(report=report, steps=steps, tool_calls=self.called_tools, elapsed_ms=self.deadline.elapsed_ms, stop_reason=stop_reason, trajectory_path=str(path))

    def execute_step(self, step: str) -> ReactRunResult:
        """Виконати один planner-крок тим самим контрольованим ReAct-циклом."""
        return self.run(step, alias_path=None)