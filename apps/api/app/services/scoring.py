from __future__ import annotations

from app.schemas import CloudResource, Finding, ScoreCard

PENALTY = {
    "critical": 22,
    "high": 14,
    "medium": 8,
    "low": 3,
    "info": 1,
}


def build_score_card(
    findings: list[Finding],
    resources: list[CloudResource],
    checks_run: int,
    checks_failed: int,
) -> ScoreCard:
    score = _score(findings)
    exposed = sum(1 for r in resources if r.public)
    return ScoreCard(
        score=score,
        grade=_grade(score),
        explanation=_explain(findings),
        resources_analyzed=len(resources),
        exposed_resources=exposed,
        checks_run=checks_run,
        checks_failed=checks_failed,
        checks_passed=max(0, checks_run - checks_failed),
    )


def _score(findings: list[Finding]) -> int:
    score = 100.0
    for finding in findings:
        score -= PENALTY[finding.severity] * finding.confidence
    return max(0, min(100, round(score)))


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def _explain(findings: list[Finding]) -> list[str]:
    if not findings:
        return ["Started at 100. No posture findings reduced the score."]
    lines = ["Started at 100."]
    for finding in findings[:8]:
        penalty = round(PENALTY[finding.severity] * finding.confidence)
        lines.append(f"-{penalty} for {finding.severity} finding: {finding.title} on {finding.resource_name}.")
    if len(findings) > 8:
        remaining = sum(round(PENALTY[f.severity] * f.confidence) for f in findings[8:])
        lines.append(f"-{remaining} across {len(findings) - 8} additional findings.")
    return lines
