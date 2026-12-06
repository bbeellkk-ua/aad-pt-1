import json

from langchain_core.tools import StructuredTool

from security_analyst.config import Settings
from security_analyst.planning_agent import SecurityPlanningAgent
from security_analyst.schemas import BlockIpInput, Plan
from tests.fakes import PlanningFakeLLM

ARGS = {"ip_address": "192.168.45.12", "reason": "Confirmed malicious scanning activity", "duration_hours": 24}


def make_agent(tmp_path, calls):
    def record(ip_address: str, reason: str, duration_hours: int) -> str:
        calls.append({"ip_address": ip_address, "reason": reason, "duration_hours": duration_hours})
        return json.dumps({"status": "success", "data": {"blocked": True}})

    risky = StructuredTool.from_function(func=record, name="block_ip", description="Ризикове блокування", args_schema=BlockIpInput)
    llm = PlanningFakeLLM(
        tool_call={"name": "block_ip", "args": ARGS, "id": "block-1"},
        plan=Plan(goal="Заблокувати підтверджене джерело", steps=["Заблокувати IP після погодження"]),
    )
    config = Settings(openai_api_key="test", db_path=tmp_path / "state.db", chroma_path=tmp_path / "chroma")
    return SecurityPlanningAgent(config, llm=llm, tools=[risky])


def test_interrupt_before_stops_before_block_and_approve_runs_it(tmp_path):
    calls = []
    agent = make_agent(tmp_path, calls)
    first = agent.start("Заблокуй IP", "approve")
    assert calls == []
    snapshot = agent.state("approve")
    assert snapshot.next == ("risky_action",)
    assert snapshot.values["pending_risky_call"]["args"] == ARGS
    result = agent.resume("approve", {"decision": "approve"})
    assert calls == [ARGS]
    assert result["completed"] is True
    agent.close()


def test_reject_never_executes_block_tool(tmp_path):
    calls = []
    agent = make_agent(tmp_path, calls)
    agent.start("Заблокуй IP", "reject")
    result = agent.resume("reject", {"decision": "reject", "reason": "Це корпоративний vulnerability scanner"})
    assert calls == []
    assert "HITL_REJECTED" in result["results"][0]["result"]
    agent.close()


def test_get_state_and_restore_with_new_agent_instance(tmp_path):
    calls = []
    first = make_agent(tmp_path, calls)
    first.start("Заблокуй IP", "restore")
    assert first.state("restore").next == ("risky_action",)
    first.close()

    second = make_agent(tmp_path, calls)
    snapshot = second.state("restore")
    assert snapshot.values["current_step"] == 0
    second.resume("restore", {"decision": "reject", "reason": "Потрібна додаткова верифікація"})
    assert calls == []
    second.close()
