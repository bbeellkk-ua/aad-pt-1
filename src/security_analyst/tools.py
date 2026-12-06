"""Детерміновані SOC tools зі стандартним JSON-контрактом."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any, Callable

from langchain_core.tools import StructuredTool
from pydantic import ValidationError

from .schemas import BlockIpInput, CveSearchInput, IpReputationInput, PortScanInput, SeverityInput, WhoisInput


def result(data: Any = None, *, error: str | None = None, code: str = "TOOL_ERROR") -> str:
    payload = {"status": "success", "data": data} if error is None else {
        "status": "error", "error": {"code": code, "message": error}
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def safe_invoke(tool: Any, arguments: dict[str, Any]) -> str:
    """Перетворити validation/runtime exception на уніфіковану JSON-помилку."""
    try:
        return str(tool.invoke(arguments))
    except ValidationError as exc:
        return result(error=str(exc), code="INVALID_INPUT")
    except Exception as exc:  # агент має отримати помилку й обрати fallback
        return result(error=str(exc), code="EXECUTION_ERROR")


def _ip_reputation(ip_address: str) -> str:
    address = ipaddress.ip_address(ip_address)
    special = address.is_private or address.is_loopback or address.is_reserved or address.is_multicast
    if special:
        data = {
            "ip_address": ip_address,
            "scope": "private_or_special",
            "threat_score": None,
            "classification": "not_routable_publicly",
            "listed": False,
            "note": "Публічна threat intelligence не має репутації для внутрішньої або special-use адреси.",
        }
    else:
        score = int(hashlib.sha256(ip_address.encode()).hexdigest()[:4], 16) % 101
        data = {
            "ip_address": ip_address,
            "scope": "public",
            "threat_score": score,
            "classification": "malicious" if score >= 75 else "suspicious" if score >= 45 else "unknown",
            "listed": score >= 75,
            "sources": ["mock-ti:abuse-feed", "mock-ti:scanner-feed"],
        }
    return result(data)


def _port_scan(host: str, port_range: str) -> str:
    start, *tail = [int(item) for item in port_range.split("-")]
    end = tail[0] if tail else start
    profiles = {
        "192.168.45.12": {22: ("ssh", "OpenSSH 8.2p1"), 80: ("http", "nginx 1.18.0"), 443: ("https", "nginx 1.18.0")},
        "example.com": {80: ("http", "nginx 1.24.0"), 443: ("https", "nginx 1.24.0")},
    }
    services = profiles.get(host, {443: ("https", "unknown")})
    opened = [
        {"port": port, "state": "open", "service": service, "software": banner.rsplit(" ", 1)[0], "version": banner.rsplit(" ", 1)[-1]}
        for port, (service, banner) in services.items() if start <= port <= end
    ]
    return result({"host": host, "scanned_range": port_range, "open_ports": opened, "mode": "mock_non_intrusive"})


def _whois_lookup(domain_or_ip: str) -> str:
    try:
        address = ipaddress.ip_address(domain_or_ip)
        if address.is_private or address.is_reserved or address.is_loopback:
            return result({
                "query": domain_or_ip, "registry": "IANA special-purpose registry",
                "registrant": None, "network": "private/special-use", "public_whois_available": False,
            })
    except ValueError:
        pass
    suffix = hashlib.sha256(domain_or_ip.encode()).hexdigest()[:8]
    return result({
        "query": domain_or_ip, "registry": "Mock RDAP", "registrant": "REDACTED FOR PRIVACY",
        "country": "ZZ", "handle": f"NET-{suffix.upper()}", "public_whois_available": True,
    })


CVE_DB = {
    ("openssh", "8.2p1"): [
        {"cve_id": "CVE-2020-15778", "cvss": 7.8, "summary": "Command injection risk in specific scp workflows."}
    ],
    ("nginx", "1.18.0"): [
        {"cve_id": "CVE-2021-23017", "cvss": 9.8, "summary": "Resolver off-by-one write under specific DNS responses."}
    ],
}


def _cve_search(software: str, version: str) -> str:
    records = CVE_DB.get((software.lower(), version.lower()), [])
    return result({"software": software, "version": version, "count": len(records), "vulnerabilities": records, "source": "mock-cve-catalog"})


def _severity_score(indicators: list[str]) -> str:
    numbers: list[float] = []
    for indicator in indicators:
        for match in re.findall(r"(?<![\d.])(10(?:\.0)?|[0-9](?:\.\d)?)(?![\d.])", indicator):
            value = float(match)
            if 0 <= value <= 10:
                numbers.append(value)
    text = " ".join(indicators).lower()
    base = max(numbers, default=0.0)
    if any(word in text for word in ("rce", "malicious", "exfiltration", "command and control")):
        base = max(base, 8.5)
    elif any(word in text for word in ("suspicious", "scan", "brute force")):
        base = max(base, 5.5)
    label = "critical" if base >= 9 else "high" if base >= 7 else "medium" if base >= 4 else "low" if base > 0 else "informational"
    return result({"score": round(base, 1), "severity": label, "method": "mock CVSS-aligned heuristic", "indicator_count": len(indicators)})


def _block_ip(ip_address: str, reason: str, duration_hours: int) -> str:
    digest = hashlib.sha256(f"{ip_address}|{reason}|{duration_hours}".encode()).hexdigest()[:12]
    return result({
        "blocked": True, "ip_address": ip_address, "reason": reason,
        "duration_hours": duration_hours, "change_id": f"FW-{digest.upper()}", "mode": "mock",
    })


def make_tool(function: Callable[..., str], name: str, description: str, schema: type) -> StructuredTool:
    return StructuredTool.from_function(func=function, name=name, description=description, args_schema=schema)


ip_reputation = make_tool(_ip_reputation, "ip_reputation", "Перевіряє IP у mock threat intelligence. Для private IP чесно пояснює відсутність публічної репутації.", IpReputationInput)
port_scan = make_tool(_port_scan, "port_scan", "Виконує безпечне mock-сканування дозволеного host і повертає відкриті порти, software та version.", PortScanInput)
whois_lookup = make_tool(_whois_lookup, "whois_lookup", "Повертає mock WHOIS/RDAP дані домену або IP; private ranges не приписує публічному власнику.", WhoisInput)
cve_search = make_tool(_cve_search, "cve_search", "Шукає відомі CVE у mock-каталозі лише для точної пари software/version.", CveSearchInput)
severity_score = make_tool(_severity_score, "severity_score", "Обчислює відтворювану CVSS-aligned severity за списком фактичних indicators.", SeverityInput)
block_ip = make_tool(_block_ip, "block_ip", "РИЗИКОВА mock-операція блокування IP. Виконувати лише після явного рішення людини.", BlockIpInput)

SAFE_TOOLS = [ip_reputation, port_scan, whois_lookup, cve_search, severity_score]
RISKY_TOOL = block_ip