"""Pydantic v2 схеми доменних tools та structured outputs."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


def validate_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("Некоректна IPv4 або IPv6 адреса") from exc


def validate_host(value: str) -> str:
    value = value.strip().lower()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not HOST_RE.fullmatch(value) or "." not in value:
            raise ValueError("Очікується коректна IP-адреса або повне доменне ім'я")
        return value


class IpReputationInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    ip_address: str = Field(description="IPv4 або IPv6 для перевірки threat intelligence")
    _ip = field_validator("ip_address")(validate_ip)


class PortScanInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    host: str = Field(description="IP-адреса або домен, дозволений для mock-сканування")
    port_range: str = Field(description="Один порт або діапазон start-end, максимум 1024 порти")
    _host = field_validator("host")(validate_host)

    @field_validator("port_range")
    @classmethod
    def valid_range(cls, value: str) -> str:
        if not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?", value):
            raise ValueError("Діапазон портів має формат 443 або 1-1024")
        parts = [int(item) for item in value.split("-")]
        start, end = (parts[0], parts[0]) if len(parts) == 1 else parts
        if not 1 <= start <= end <= 65535:
            raise ValueError("Порти мають бути у межах 1..65535")
        if end - start + 1 > 1024:
            raise ValueError("За один виклик дозволено перевірити максимум 1024 порти")
        return f"{start}-{end}" if start != end else str(start)


class WhoisInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    domain_or_ip: str = Field(description="Домен або IP для mock WHOIS/RDAP lookup")
    _target = field_validator("domain_or_ip")(validate_host)


class CveSearchInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    software: str = Field(min_length=2, max_length=80, description="Назва виявленого програмного забезпечення")
    version: str = Field(min_length=1, max_length=40, description="Точна версія програмного забезпечення")

    @field_validator("software", "version")
    @classmethod
    def safe_text(cls, value: str) -> str:
        if not re.fullmatch(r"[\w.+:/ -]+", value, flags=re.UNICODE):
            raise ValueError("Поле містить недозволені символи")
        return value


class SeverityInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    indicators: list[str] = Field(min_length=1, max_length=20, description="Спостережені індикатори та CVSS scores/vectors")

    @field_validator("indicators")
    @classmethod
    def valid_indicators(cls, values: list[str]) -> list[str]:
        cleaned = [item.strip() for item in values]
        if any(not item or len(item) > 300 for item in cleaned):
            raise ValueError("Кожен indicator має містити 1–300 символів")
        return cleaned


class BlockIpInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    ip_address: str = Field(description="IP, яку оператор погоджує заблокувати")
    reason: str = Field(min_length=10, max_length=500, description="Аудитована причина блокування")
    duration_hours: int = Field(ge=1, le=720, description="Тривалість блокування у годинах")
    _ip = field_validator("ip_address")(validate_ip)

    @field_validator("reason")
    @classmethod
    def meaningful_reason(cls, value: str) -> str:
        if len(set(value.lower().split())) < 2:
            raise ValueError("Причина має бути змістовною")
        return value


class KnowledgeSearchInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    query: str = Field(min_length=3, max_length=500, description="Запит про MITRE, OWASP, CVSS або SOC-процедуру")

    @field_validator("query")
    @classmethod
    def not_only_punctuation(cls, value: str) -> str:
        if not any(char.isalnum() for char in value):
            raise ValueError("Запит має містити слова")
        return value


class SecurityReport(BaseModel):
    answer: str = Field(description="Фактичний підсумок розслідування")
    severity: Literal["informational", "low", "medium", "high", "critical", "unknown"] = "unknown"
    indicators: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class Plan(BaseModel):
    goal: str = Field(min_length=3, description="Ціль SOC-розслідування")
    steps: list[str] = Field(min_length=1, max_length=8, description="Послідовні виконувані кроки")


class ReplanDecision(BaseModel):
    action: Literal["continue", "replan", "finish"]
    updated_steps: Optional[list[str]] = None
    reasoning: str = Field(min_length=2)

    @model_validator(mode="after")
    def replan_needs_steps(self) -> "ReplanDecision":
        if self.action == "replan" and not self.updated_steps:
            raise ValueError("Для replan потрібні updated_steps")
        return self