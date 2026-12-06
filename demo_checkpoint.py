"""Checkpoint demo: pause в одному процесі, get_state і restore в іншому."""

import argparse
import json

from demo_hitl import build


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["pause", "state", "restore"])
    parser.add_argument("--thread-id", default="checkpoint-demo")
    args = parser.parse_args()
    agent = build()
    try:
        if args.phase == "pause": output = agent.start("Розслідуй і підготуй блокування IP", args.thread_id)
        elif args.phase == "state":
            state = agent.state(args.thread_id); output = {"values": state.values, "next": state.next, "metadata": state.metadata}
        else: output = agent.resume(args.thread_id, {"decision": "reject", "reason": "Демонстраційне відновлення без зміни firewall"})
        print(json.dumps(output, ensure_ascii=False, indent=2, default=str))
    finally: agent.close()


if __name__ == "__main__": main()