from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable

from app.schemas import CloudResource, Finding, RuleInfo, Severity

SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 9200, 27017, 1433, 1521}
SENSITIVE_PORT_NAMES = {
    22: "SSH (22)",
    3389: "RDP (3389)",
    5432: "PostgreSQL (5432)",
    3306: "MySQL (3306)",
    6379: "Redis (6379)",
    9200: "Elasticsearch (9200)",
    27017: "MongoDB (27017)",
    1433: "SQL Server (1433)",
    1521: "Oracle (1521)",
}
SEVERITY_ORDER: list[Severity] = ["info", "low", "medium", "high", "critical"]


@dataclass
class Detail:
    description: str
    impact: str
    remediation: str
    safer_example: str | None = None
    affected_field: str | None = None
    confidence: float = 0.85
    references: list[str] = field(default_factory=list)
    severity: Severity | None = None


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    providers: list[str]
    description: str
    check: Callable[[CloudResource], Detail | None]
    strict_bump: bool = False


REGISTRY: list[Rule] = []


def rule(
    *,
    id: str,
    title: str,
    category: str,
    severity: Severity,
    providers: list[str],
    description: str,
    strict_bump: bool = False,
) -> Callable[[Callable[[CloudResource], Detail | None]], Callable[[CloudResource], Detail | None]]:
    def decorator(fn: Callable[[CloudResource], Detail | None]) -> Callable[[CloudResource], Detail | None]:
        REGISTRY.append(
            Rule(
                id=id,
                title=title,
                category=category,
                severity=severity,
                providers=providers,
                description=description,
                check=fn,
                strict_bump=strict_bump,
            )
        )
        return fn

    return decorator


def rule_catalog() -> list[RuleInfo]:
    return [
        RuleInfo(
            id=r.id,
            title=r.title,
            category=r.category,
            severity=r.severity,
            providers=r.providers,
            description=r.description,
        )
        for r in REGISTRY
    ]


def build_finding(rule_def: Rule, resource: CloudResource, detail: Detail, strict_mode: bool) -> Finding:
    severity = detail.severity or rule_def.severity
    if strict_mode and rule_def.strict_bump:
        severity = _bump(severity)
    return Finding(
        id=f"{rule_def.id}:{resource.id}",
        rule_id=rule_def.id,
        title=rule_def.title,
        severity=severity,
        status="warn" if severity in {"low", "info"} else "fail",
        category=rule_def.category,
        provider=resource.provider,
        account=resource.account,
        region=resource.region,
        resource_type=resource.resource_type,
        resource_name=resource.name,
        resource_path=resource.path,
        affected_field=detail.affected_field,
        description=detail.description,
        impact=detail.impact,
        remediation=detail.remediation,
        safer_example=detail.safer_example,
        confidence=detail.confidence,
        references=detail.references,
    )


def _bump(severity: Severity) -> Severity:
    index = SEVERITY_ORDER.index(severity)
    return SEVERITY_ORDER[min(index + 1, len(SEVERITY_ORDER) - 1)]


def blob(resource: CloudResource) -> str:
    return json.dumps(resource.raw, default=str).lower()


def type_matches(resource: CloudResource, tokens: list[str]) -> bool:
    rtype = resource.resource_type.lower()
    return any(token in rtype for token in tokens)


def ports(resource: CloudResource) -> set[int]:
    found: set[int] = set()
    raw = resource.raw
    for key in ("port", "from_port", "to_port", "destination_port", "dest_port"):
        _add_port(found, raw.get(key))
    for key in ("ports", "allowed_ports", "destination_ports"):
        value = raw.get(key)
        if isinstance(value, list):
            for item in value:
                _add_port(found, item)
    if isinstance(raw.get("from_port"), int) and isinstance(raw.get("to_port"), int):
        low, high = raw["from_port"], raw["to_port"]
        if 0 <= low <= high and high - low <= 65535:
            for candidate in SENSITIVE_PORTS:
                if low <= candidate <= high:
                    found.add(candidate)
    return found


def _add_port(found: set[int], value: object) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        found.add(value)
    elif isinstance(value, str) and value.isdigit():
        found.add(int(value))


def exposed_ports(resource: CloudResource) -> set[int]:
    found = ports(resource)
    if not found:
        return set()
    return SENSITIVE_PORTS.intersection(found)


def has_tag(resource: CloudResource, keys: list[str]) -> bool:
    return any(key in resource.tags for key in keys)


def contains(resource: CloudResource, tokens: list[str]) -> bool:
    text = blob(resource)
    return any(token in text for token in tokens)
