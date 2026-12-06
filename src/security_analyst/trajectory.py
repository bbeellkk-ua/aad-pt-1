"""Атомарний JSON-аудит траєкторії SOC-агента."""

import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class TrajectoryLogger:
    def __init__(self, output_dir: Path):
        self.output_dir = Path(output_dir)
        self.run_id = uuid.uuid4().hex
        self.started_at = time.monotonic()
        self.steps: list[dict[str, Any]] = []

    @staticmethod
    def _text(value: Any, limit: int = 4000) -> str:
        raw = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        return raw[:limit]

    def log(self, node: str, input_data: Any, output_data: Any, tool_calls: list[dict[str, Any]] | None = None, duration_ms: int = 0) -> None:
        self.steps.append({
            "step_number": len(self.steps) + 1, "node": node,
            "input": self._text(input_data), "output": self._text(output_data),
            "tool_calls": tool_calls or [], "timestamp": datetime.now(timezone.utc).isoformat(),
            "duration_ms": duration_ms, "elapsed_ms": int((time.monotonic() - self.started_at) * 1000),
        })

    def save(self, stop_reason: str, alias: Path | None = None) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        target = self.output_dir / f"{self.run_id}.json"
        payload = {
            "run_id": self.run_id, "stop_reason": stop_reason,
            "total_steps": len(self.steps), "total_time_ms": int((time.monotonic() - self.started_at) * 1000),
            "trajectory": self.steps,
        }
        encoded = json.dumps(payload, ensure_ascii=False, indent=2)
        temporary = target.with_suffix(".tmp")
        temporary.write_text(encoded, encoding="utf-8")
        temporary.replace(target)
        if alias:
            Path(alias).write_text(encoded, encoding="utf-8")
        return target
