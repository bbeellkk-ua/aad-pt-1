"""Детермінована демонстрація interrupt_before, approve та reject."""

import argparse
import json
from pathlib import Path

from langchain_core.messages import AIMessage
from langchain_core.tools import StructuredTool

from security_analyst.config import Settings
from security_analyst.planning_agent import SecurityPlanningAgent
from security_analyst.schemas import BlockIpInput, Plan, ReplanDecision, SecurityReport

ARGS = {"ip_address": "192.168.45.12", "reason": "Confirmed malicious scanning activity", "duration_hours": 24}


class Static:
    def __init__(self, value): self.value = value
    def invoke(self, messages): return self.value


class DemoLLM:
    def bind_tools(self, tools): return Static(AIMessage(content="", tool_calls=[{"name": "block_ip", "args": ARGS, "id": "demo"}]))
    def with_structured_output(self, schema):
        if schema is Plan: return Static(Plan(goal="Безпечно заблокувати IP", steps=["Заблокувати IP після HITL"]))
        if schema is ReplanDecision: return Static(ReplanDecision(action="finish", reasoning="HITL опрацьовано"))
        return Static(SecurityReport(answer="Крок виконано"))


def build() -> SecurityPlanningAgent:
    tool = StructuredTool.from_function(
        func=lambda ip_address, reason, duration_hours: json.dumps({"status": "success", "data": {"blocked": True, "ip_address": ip_address, "duration_hours": duration_hours}}, ensure_ascii=False),
        name="block_ip", description="Mock блокування", args_schema=BlockIpInput,
    )
    return SecurityPlanningAgent(Settings(openai_api_key="demo", db_path=Path("agent_state.db")), llm=DemoLLM(), tools=[tool])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["start", "state", "approve", "reject"])
    parser.add_argument("--thread-id", required=True)
    parser.add_argument("--reason", default="False positive: authorized scanner")
    args = parser.parse_args()
    agent = build()
    try:
        if args.action == "start": output = agent.start("Заблокуй підозрілий IP", args.thread_id)
        elif args.action == "state":
            state = agent.state(args.thread_id); output = {"values": state.values, "next": state.next}
        else: output = agent.resume(args.thread_id, {"decision": args.action, "reason": args.reason})
        print(json.dumps(output, ensure_ascii=False, indent=2, default=str))
    finally: agent.close()


if __name__ == "__main__": main()
