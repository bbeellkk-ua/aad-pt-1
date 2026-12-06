"""Plan-and-Execute: planner → ReAct executor → replanner, SQLite та HITL."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Literal

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph

from .config import Settings
from .knowledge import KnowledgeBase
from .models import PlanningState
from .react_agent import SecurityReactAgent
from .schemas import Plan, ReplanDecision
from .tools import RISKY_TOOL, SAFE_TOOLS, safe_invoke

PLANNER_PROMPT = """Ти planner SOC-розслідування. Побудуй повний план до виконання.
Для alert про IP передбач reputation, WHOIS, port scan, CVE для фактично виявлених software/version,
severity та за потреби MITRE/policy через knowledge tool. Один крок — одна чітка ціль.
block_ip додавай лише коли користувач прямо просить блокування; це HITL-операція."""

REPLANNER_PROMPT = """Оціни фактичний результат одного кроку. continue означає виконати початковий хвіст,
replan — замінити лише невиконані кроки, finish — ціль досягнуто або продовження неможливе."""


class SecurityPlanningAgent:
    def __init__(self, settings: Settings, llm: Any = None, tools: list[Any] | None = None):
        self.settings = settings
        if llm is None:
            kwargs: dict[str, Any] = {"model": settings.openai_model, "api_key": settings.openai_api_key, "temperature": 0, "max_retries": 2}
            if settings.openai_base_url:
                kwargs["base_url"] = settings.openai_base_url
            llm = ChatOpenAI(**kwargs)
        self.llm = llm
        knowledge_tool = KnowledgeBase(settings.chroma_path).as_tool()
        self.tools = tools or [*SAFE_TOOLS, knowledge_tool, RISKY_TOOL]
        self.tool_map = {item.name: item for item in self.tools}
        self.planner_llm = llm.with_structured_output(Plan)
        self.replanner_llm = llm.with_structured_output(ReplanDecision)
        self.selector_llm = llm.bind_tools(self.tools)
        safe_executor_tools = [item for item in self.tools if item.name != RISKY_TOOL.name]
        self.react_executor = SecurityReactAgent(settings, tools=safe_executor_tools, llm=llm)

        settings.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(str(settings.db_path), check_same_thread=False)
        from langgraph.checkpoint.sqlite import SqliteSaver
        self.checkpointer = SqliteSaver(self.connection)
        self.graph = self._build_graph().compile(checkpointer=self.checkpointer, interrupt_before=["risky_action"])

    def close(self) -> None:
        self.connection.close()

    def _build_graph(self) -> StateGraph:
        graph = StateGraph(PlanningState)
        graph.add_node("planner", self._planner_node)
        graph.add_node("executor", self._executor_node)
        graph.add_node("risky_action", self._risky_action_node)
        graph.add_node("replanner", self._replanner_node)
        graph.add_edge(START, "planner")
        graph.add_edge("planner", "executor")
        graph.add_conditional_edges("executor", self._after_executor, {"risky_action": "risky_action", "replanner": "replanner"})
        graph.add_edge("risky_action", "replanner")
        graph.add_conditional_edges("replanner", self._after_replanner, {"executor": "executor", "end": END})
        return graph

    def _planner_node(self, state: PlanningState) -> dict[str, Any]:
        plan = self.planner_llm.invoke([SystemMessage(content=PLANNER_PROMPT), HumanMessage(content=state["user_query"])])
        return {"goal": plan.goal, "plan": plan.steps, "current_step": 0, "results": [], "completed": False,
                "messages": [AIMessage(content="План:\n- " + "\n- ".join(plan.steps))]}

    def _executor_node(self, state: PlanningState) -> dict[str, Any]:
        index = state["current_step"]
        if index >= len(state["plan"]):
            return {"completed": True}
        step = state["plan"][index]
        selection = self.selector_llm.invoke([
            SystemMessage(content="Обери tool лише якщо крок цього потребує. block_ip дозволений тільки для явного кроку блокування."),
            HumanMessage(content=f"Ціль: {state['goal']}\nКрок: {step}\nПопередні результати: {json.dumps(state.get('results', []), ensure_ascii=False)}"),
        ])
        calls = getattr(selection, "tool_calls", []) or []
        if calls and calls[0].get("name") == RISKY_TOOL.name:
            call = calls[0]
            return {"pending_risky_call": {"name": call["name"], "args": call.get("args", {}), "step": step}, "hitl_decision": None}

        # Безпечний крок виконує вкладений ReAct, а не одноразовий tool dispatcher.
        run = self.react_executor.execute_step(
            f"Виконай лише цей крок SOC-плану: {step}. Контекст попередніх кроків: {json.dumps(state.get('results', []), ensure_ascii=False)}"
        )
        record = {"step": index + 1, "description": step, "tools": run.tool_calls, "result": run.report.model_dump(), "stop_reason": run.stop_reason}
        return {"current_step": index + 1, "results": [*state.get("results", []), record], "messages": [AIMessage(content=json.dumps(record, ensure_ascii=False))]}

    @staticmethod
    def _after_executor(state: PlanningState) -> Literal["risky_action", "replanner"]:
        return "risky_action" if state.get("pending_risky_call") else "replanner"

    def _risky_action_node(self, state: PlanningState) -> dict[str, Any]:
        pending = state["pending_risky_call"] or {}
        decision = state.get("hitl_decision") or {"decision": "reject", "reason": "Рішення оператора відсутнє"}
        action = decision.get("decision", "reject")
        args = decision.get("args", pending.get("args", {})) if action == "edit" else pending.get("args", {})
        if action in {"approve", "edit"}:
            output = safe_invoke(self.tool_map[RISKY_TOOL.name], args)
        else:
            output = json.dumps({"status": "error", "error": {"code": "HITL_REJECTED", "message": decision.get("reason", "Оператор відхилив блокування")}}, ensure_ascii=False)
        index = state["current_step"]
        record = {"step": index + 1, "description": pending.get("step"), "tools": [RISKY_TOOL.name], "result": output, "hitl": action}
        return {"current_step": index + 1, "results": [*state.get("results", []), record], "pending_risky_call": None,
                "hitl_decision": None, "messages": [AIMessage(content=json.dumps(record, ensure_ascii=False))]}

    def _replanner_node(self, state: PlanningState) -> dict[str, Any]:
        index = state["current_step"]
        if index >= len(state["plan"]):
            return {"completed": True, "final_answer": "Розслідування завершено.\n" + json.dumps(state.get("results", []), ensure_ascii=False, indent=2)}
        decision = self.replanner_llm.invoke([
            SystemMessage(content=REPLANNER_PROMPT),
            HumanMessage(content=f"Ціль: {state['goal']}\nПлан: {state['plan']}\nВиконано: {index}\nРезультати: {state.get('results', [])}"),
        ])
        if decision.action == "finish":
            return {"completed": True, "final_answer": decision.reasoning}
        if decision.action == "replan" and decision.updated_steps:
            return {"plan": [*state["plan"][:index], *decision.updated_steps], "messages": [AIMessage(content=decision.reasoning)]}
        return {"messages": [AIMessage(content=decision.reasoning)]}

    @staticmethod
    def _after_replanner(state: PlanningState) -> Literal["executor", "end"]:
        return "end" if state.get("completed") else "executor"

    @staticmethod
    def config(thread_id: str) -> dict[str, Any]:
        if not thread_id.strip():
            raise ValueError("thread_id не може бути порожнім")
        return {"configurable": {"thread_id": thread_id}, "recursion_limit": 50}

    def start(self, query: str, thread_id: str) -> dict[str, Any]:
        if not query.strip():
            raise ValueError("Запит не може бути порожнім")
        initial: PlanningState = {"messages": [HumanMessage(content=query)], "user_query": query, "plan": [], "current_step": 0, "results": [], "completed": False}
        return self.graph.invoke(initial, config=self.config(thread_id))

    def resume(self, thread_id: str, decision: dict[str, Any] | None = None) -> dict[str, Any]:
        snapshot = self.state(thread_id)
        if not snapshot.values:
            raise ValueError(f"Сесію '{thread_id}' не знайдено")
        if decision is not None:
            if snapshot.next != ("risky_action",):
                raise ValueError("Сесія не очікує HITL-рішення")
            self.graph.update_state(self.config(thread_id), {"hitl_decision": decision})
        return self.graph.invoke(None, config=self.config(thread_id))

    def state(self, thread_id: str) -> Any:
        return self.graph.get_state(self.config(thread_id))