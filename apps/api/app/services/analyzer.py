from collections import Counter
from app.schemas import AnalyzeRequest, AnalyzeResponse
from app.services.parser import parse_document, detect_provider, normalize_resources
from app.services.rules import evaluate

PENALTY = {
    "critical": 22,
    "high": 14,
    "medium": 8,
    "low": 3,
    "info": 0,
}


def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    data = parse_document(request.content)
    provider = detect_provider(data, request.cloud_provider)
    resources = normalize_resources(data, provider)
    findings = evaluate(resources)
    if request.enabled_rule_categories:
        allowed = {category.lower() for category in request.enabled_rule_categories}
        findings = [finding for finding in findings if finding.category.lower() in allowed]
    score = _score(findings)
    grade = _grade(score)
    severity_counts = Counter(f.severity for f in findings)
    category_counts = Counter(f.category for f in findings)
    summary = _summary(score, provider, len(resources), len(findings))
    return AnalyzeResponse(
        score=score,
        grade=grade,
        summary=summary,
        provider_detected=provider,
        resources=resources,
        findings=findings,
        severity_counts={key: severity_counts.get(key, 0) for key in ["critical", "high", "medium", "low", "info"]},
        category_counts=dict(category_counts),
        recommended_next_steps=_next_steps(findings),
        score_explanation=_explain_score(findings),
    )


def _score(findings) -> int:
    score = 100
    for finding in findings:
        score -= int(PENALTY[finding.severity] * finding.confidence)
    return max(0, min(100, score))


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


def _summary(score: int, provider: str, resource_count: int, finding_count: int) -> str:
    if finding_count == 0:
        return f"Cloudline reviewed {resource_count} {provider} resources and did not find high-risk posture issues in the supplied inventory."
    return f"Cloudline reviewed {resource_count} {provider} resources, found {finding_count} posture findings, and assigned a score of {score}."


def _next_steps(findings) -> list[str]:
    steps: list[str] = []
    if any(f.category == "Network Exposure" for f in findings):
        steps.append("Restrict public ingress rules before treating this inventory as production-ready.")
    if any(f.category == "IAM & Permissions" for f in findings):
        steps.append("Replace broad IAM access with least-privilege roles and scoped resources.")
    if any(f.category in {"Storage", "Database"} for f in findings):
        steps.append("Review public data paths and move storage or databases behind private access patterns.")
    if any(f.category == "Encryption" for f in findings):
        steps.append("Enable encryption at rest using provider-managed or customer-managed keys.")
    if not steps:
        steps.append("Keep exporting inventories regularly and compare posture drift over time.")
    return steps


def _explain_score(findings) -> list[str]:
    if not findings:
        return ["Started at 100 and no active posture findings reduced the score."]
    explanation = ["Started at 100."]
    for finding in findings[:8]:
        penalty = int(PENALTY[finding.severity] * finding.confidence)
        explanation.append(f"-{penalty} for {finding.severity} finding: {finding.title} on {finding.resource_name}.")
    if len(findings) > 8:
        explanation.append(f"Additional findings were included in the final score but not expanded here.")
    return explanation
