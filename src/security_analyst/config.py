"""Конфігурація агента без секретів у коді."""

import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator


class Settings(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    openai_api_key: str = Field(min_length=1)
    openai_model: str = Field(default="gpt-4.1-mini", min_length=1)
    openai_base_url: Optional[str] = None
    db_path: Path = Path("agent_state.db")
    chroma_path: Path = Path("chroma_db")
    max_steps: int = Field(default=10, ge=1, le=10)
    timeout_seconds: float = Field(default=120, gt=0, le=120)
    max_repeats: int = Field(default=3, ge=2, le=5)

    @field_validator("openai_base_url", mode="before")
    @classmethod
    def blank_url_is_none(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        return cls(
            openai_api_key=os.getenv("OPENAI_API_KEY", ""),
            openai_model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
            openai_base_url=os.getenv("OPENAI_BASE_URL"),
            db_path=os.getenv("AGENT_DB_PATH", "agent_state.db"),
            chroma_path=os.getenv("CHROMA_PATH", "chroma_db"),
            max_steps=int(os.getenv("MAX_STEPS", "10")),
            timeout_seconds=float(os.getenv("TIMEOUT_SECONDS", "120")),
            max_repeats=int(os.getenv("MAX_REPEATS", "3")),
        )
