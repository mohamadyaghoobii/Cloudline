from __future__ import annotations

from collections import Counter

from app.schemas import AnalyzeRequest, AnalyzeResponse, CATEGORIES, Finding
from app.services.parser import detect_provider, normalize_resources, parse_document
from app.services.rules import evaluate
from app.services.scoring import build_score_card

SEVERITY_KEYS = ["critical", "high", "medium", "low", "info"]


def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    data = parse_document(request.content, request.input_type)
    provider = detect_provider(data, None if request.provider == "auto" else request.provider)
    resources = normalize_resources(data, provider)
    if not resources:
        raise ValueError("No cloud resources were found in the inventory. Expected a list or a 'resources' array.")

    evaluation = evaluate(resources, strict_mode=request.strict_mode)
    findings = _filter_categories(evaluation.findings, request.enabled_categories)
    checks_failed = len(findings)

    score_card = build_score_card(findings, resources, evaluation.checks_run, checks_failed)
    severity_counts = Counter(f.severity for f in findings)
    category_counts = Counter(f.category for f in findings)

    return AnalyzeResponse(
        score=score_card.score,
        grade=score_card.grade,
        summary=_summary(score_card.score, provider, len(resources), len(findings)),
        provider_detected=provider,
        account_label=request.account_label,
        environment=request.environment,
        resources=resources,
        exposed_resources=score_card.exposed_resources,
        findings=findings,
        severity_counts={key: severity_counts.get(key, 0) for key in SEVERITY_KEYS},
        category_counts={key: category_counts[key] for key in CATEGORIES if category_counts.get(key)},
        score_card=score_card,
        recommended_next_steps=_next_steps(findings),
    )


def _filter_categories(findings: list[Finding], enabled: list[str] | None) -> list[Finding]:
    if not enabled:
        return findings
    allowed = {category.lower() for category in enabled}
    return [finding for finding in findings if finding.category.lower() in allowed]


def _summary(score: int, provider: str, resource_count: int, finding_count: int) -> str:
    label = provider.upper() if provider != "generic" else "generic"
    if finding_count == 0:
        return f"Reviewed {resource_count} {label} resources and found no posture issues in the supplied inventory."
    return (
        f"Reviewed {resource_count} {label} resources, found {finding_count} posture "
        f"{'finding' if finding_count == 1 else 'findings'}, and scored the inventory {score}/100."
    )


def _next_steps(findings: list[Finding]) -> list[str]:
    categories = {f.category for f in findings}
    steps: list[str] = []
    criticals = [f for f in findings if f.severity == "critical"]
    if criticals:
        steps.append(f"Fix {len(criticals)} critical exposure(s) first, starting with {criticals[0].resource_name}.")
    if "Network Exposure" in categories:
        steps.append("Restrict public ingress and close sensitive ports before treating this inventory as production-ready.")
    if "IAM & Permissions" in categories:
        steps.append("Replace broad or wildcard identity access with least-privilege roles and scoped resources.")
    if categories & {"Storage Exposure", "Database Exposure"}:
        steps.append("Move public storage and databases behind private access patterns.")
    if "Encryption" in categories:
        steps.append("Enable encryption at rest using provider-managed or customer-managed keys.")
    if categories & {"Logging & Monitoring", "Backup & Recovery"}:
        steps.append("Turn on logging and backups so incidents can be detected and recovered.")
    if not steps:
        steps.append("Keep exporting inventories regularly and compare posture drift over time.")
    return steps
