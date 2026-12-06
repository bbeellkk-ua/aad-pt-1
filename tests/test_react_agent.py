import json

from langchain_core.messages import AIMessage

from security_analyst.config import Settings
from security_analyst.react_agent import SecurityReactAgent
from security_analyst.tools import ip_reputation
from tests.fakes import ReactFakeLLM


def settings(**values):
    return Settings(openai_api_key="test", **values)


def test_react_tool_cycle_and_trajectory(tmp_path):
    call = {"name": "ip_reputation", "args": {"ip_address": "192.168.45.12"}, "id": "one"}
    llm = ReactFakeLLM([AIMessage(content="", tool_calls=[call]), AIMessage(content="Private IP перевірено")])
    alias = tmp_path / "trajectory.json"
    result = SecurityReactAgent(settings(), tools=[ip_reputation], llm=llm).run("Перевір IP", tmp_path / "logs", alias)
    assert result.stop_reason == "completed"
    assert result.tool_calls == ["ip_reputation"]
    content = json.loads(alias.read_text())
    assert {step["node"] for step in content["trajectory"]} == {"agent", "tools", "formatter"}


def test_max_steps_stops_before_tool(tmp_path):
    call = {"name": "ip_reputation", "args": {"ip_address": "8.8.8.8"}, "id": "one"}
    agent = SecurityReactAgent(settings(max_steps=1), tools=[ip_reputation], llm=ReactFakeLLM([AIMessage(content="", tool_calls=[call])]))
    result = agent.run("test", tmp_path, None)
    assert result.stop_reason == "max_steps"
    assert result.tool_calls == []


def test_repeated_calls_are_stopped(tmp_path):
    call = {"name": "ip_reputation", "args": {"ip_address": "8.8.8.8"}, "id": "same"}
    agent = SecurityReactAgent(settings(max_repeats=3), tools=[ip_reputation], llm=ReactFakeLLM([AIMessage(content="", tool_calls=[call])]))
    assert agent.run("repeat", tmp_path, None).stop_reason == "loop_detected"