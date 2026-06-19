from __future__ import annotations

from dataclasses import dataclass

from app.schemas import CloudResource, Finding, RuleInfo
from app.services.rules import aws, azure, common, gcp, generic  # noqa: F401
from app.services.rules.base import REGISTRY, build_finding, rule_catalog

RULES: list[RuleInfo] = rule_catalog()


@dataclass
class EvaluationResult:
    findings: list[Finding]
    checks_run: int
    checks_failed: int


def evaluate(resources: list[CloudResource], strict_mode: bool = False) -> EvaluationResult:
    findings: list[Finding] = []
    checks_run = 0
    for resource in resources:
        for rule_def in REGISTRY:
            if resource.provider not in rule_def.providers:
                continue
            checks_run += 1
            detail = rule_def.check(resource)
            if detail is not None:
                findings.append(build_finding(rule_def, resource, detail, strict_mode))
    findings.sort(key=_sort_key)
    return EvaluationResult(findings=findings, checks_run=checks_run, checks_failed=len(findings))


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sort_key(finding: Finding) -> tuple[int, float]:
    return (_SEVERITY_RANK.get(finding.severity, 9), -finding.confidence)
