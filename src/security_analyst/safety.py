"""Захисні механізми ReAct-циклу."""

import json
import time
from collections import deque
from typing import Any


class AgentTimeoutError(TimeoutError):
    """Загальний deadline запуску вичерпано."""


class Deadline:
    def __init__(self, timeout_seconds: float):
        self.started_at = time.monotonic()
        self.timeout_seconds = timeout_seconds

    @property
    def elapsed_ms(self) -> int:
        return int((time.monotonic() - self.started_at) * 1000)

    def check(self) -> None:
        if time.monotonic() - self.started_at >= self.timeout_seconds:
            raise AgentTimeoutError(f"Досягнуто загальний timeout {self.timeout_seconds:g} с")


class LoopDetector:
    def __init__(self, max_repeats: int = 3):
        self.recent: deque[str] = deque(maxlen=max_repeats)
        self.max_repeats = max_repeats

    def check(self, name: str, arguments: dict[str, Any]) -> bool:
        fingerprint = f"{name}:{json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)}"
        self.recent.append(fingerprint)
        return len(self.recent) == self.max_repeats and len(set(self.recent)) == 1
