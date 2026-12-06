"""CLI для live-запусків ReAct та Plan-and-Execute."""

import argparse
import json

from .config import Settings
from .knowledge import KnowledgeBase
from .planning_agent import SecurityPlanningAgent
from .react_agent import SecurityReactAgent
from .tools import SAFE_TOOLS


def main() -> None:
    parser = argparse.ArgumentParser(description="Security Analyst agent, варіант 6")
    sub = parser.add_subparsers(dest="command", required=True)
    react = sub.add_parser("react")
    react.add_argument("--query", required=True)
    plan = sub.add_parser("plan")
    plan.add_argument("--query", required=True)
    plan.add_argument("--thread-id", required=True)
    state = sub.add_parser("state")
    state.add_argument("--thread-id", required=True)
    args = parser.parse_args()
    settings = Settings.from_env()

    if args.command == "react":
        rag = KnowledgeBase(settings.chroma_path).as_tool()
        output = SecurityReactAgent(settings, tools=[*SAFE_TOOLS, rag]).run(args.query).model_dump()
    else:
        agent = SecurityPlanningAgent(settings)
        try:
            if args.command == "plan":
                output = agent.start(args.query, args.thread_id)
            else:
                snapshot = agent.state(args.thread_id)
                output = {"values": snapshot.values, "next": snapshot.next, "metadata": snapshot.metadata}
        finally:
            agent.close()
    print(json.dumps(output, ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()
