from langchain_core.messages import AIMessage

from security_analyst.schemas import Plan, ReplanDecision, SecurityReport


class SequenceRunnable:
    def __init__(self, responses):
        self.responses = list(responses)
        self.index = 0

    def invoke(self, messages):
        response = self.responses[min(self.index, len(self.responses) - 1)]
        self.index += 1
        if isinstance(response, Exception):
            raise response
        return response


class ReactFakeLLM:
    def __init__(self, responses, report=None):
        self.runnable = SequenceRunnable(responses)
        self.report = report or SecurityReport(answer="Тестове розслідування завершено", severity="medium")

    def bind_tools(self, tools):
        return self.runnable

    def with_structured_output(self, schema):
        return SequenceRunnable([self.report])


class PlanningFakeLLM:
    def __init__(self, tool_call=None, plan=None):
        self.tool_call = tool_call
        self.plan = plan or Plan(goal="Розслідувати alert", steps=["Перевірити reputation IP"])

    def bind_tools(self, tools):
        if self.tool_call:
            return SequenceRunnable([AIMessage(content="", tool_calls=[self.tool_call])])
        return SequenceRunnable([AIMessage(content="Крок не потребує прямого tool")])

    def with_structured_output(self, schema):
        if schema is Plan:
            return SequenceRunnable([self.plan])
        if schema is ReplanDecision:
            return SequenceRunnable([ReplanDecision(action="finish", reasoning="Достатньо фактів")])
        return SequenceRunnable([SecurityReport(answer="Крок виконано", severity="low")])
