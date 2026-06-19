from __future__ import annotations

from app.schemas import AnalyzeResponse, Finding
from app.services.ai.base import AIProvider


class DeterministicProvider(AIProvider):
    """Local, key-free narrator. Builds readable text from structured results."""

    name = "deterministic"
    enabled = False

    def summarize(self, result: AnalyzeResponse, audience: str) -> str:
        if audience == "executive":
            return self._executive(result)
        return self._engineer(result)

    def _executive(self, result: AnalyzeResponse) -> str:
        sev = result.severity_counts
        headline = (
            f"Cloud posture score is {result.score}/100 (grade {result.grade}) for the reviewed "
            f"{result.provider_detected.upper()} inventory of {len(result.resources)} resources."
        )
        risk = (
            f"There are {sev['critical']} critical and {sev['high']} high findings, with "
            f"{result.exposed_resources} internet-exposed resources."
        )
        action = result.recommended_next_steps[0] if result.recommended_next_steps else "No immediate action required."
        return "\n".join([headline, risk, f"Recommended focus: {action}"])

    def _engineer(self, result: AnalyzeResponse) -> str:
        lines = [
            f"Posture: {result.score}/100 (grade {result.grade}) across {len(result.resources)} resources.",
            f"Severity: " + ", ".join(f"{k} {v}" for k, v in result.severity_counts.items() if v),
        ]
        top = result.findings[:5]
        if top:
            lines.append("Top findings:")
            for finding in top:
                lines.append(f"- [{finding.severity}] {finding.title} on {finding.resource_name} — {finding.remediation}")
        lines.append("Next steps:")
        lines.extend(f"- {step}" for step in result.recommended_next_steps)
        return "\n".join(lines)

    def remediate(self, finding: Finding, output_format: str) -> str:
        if output_format == "ticket":
            return self._ticket(finding)
        if output_format == "pull_request":
            return self._pull_request(finding)
        return self._notes(finding)

    def _notes(self, finding: Finding) -> str:
        lines = [
            f"Finding: {finding.title}",
            f"Severity: {finding.severity} ({finding.category})",
            f"Resource: {finding.resource_type} / {finding.resource_name}",
            f"Why it matters: {finding.impact}",
            f"Fix: {finding.remediation}",
        ]
        if finding.safer_example:
            lines.append(f"Safer configuration: {finding.safer_example}")
        return "\n".join(lines)

    def _ticket(self, finding: Finding) -> str:
        return "\n".join(
            [
                f"Title: [{finding.severity.upper()}] {finding.title} ({finding.resource_name})",
                "",
                f"Category: {finding.category}",
                f"Resource: {finding.resource_type} / {finding.resource_name}",
                f"Region: {finding.region or 'n/a'}",
                "",
                "## Impact",
                finding.impact,
                "",
                "## Remediation",
                finding.remediation,
                f"Safer example: {finding.safer_example}" if finding.safer_example else "",
                "",
                "## Acceptance criteria",
                "- [ ] Posture re-scan no longer reports this finding.",
            ]
        ).strip()

    def _pull_request(self, finding: Finding) -> str:
        return "\n".join(
            [
                f"### Harden {finding.resource_name}: {finding.title}",
                "",
                f"This change addresses a **{finding.severity}** {finding.category} finding.",
                "",
                f"- **Resource:** `{finding.resource_type}` / `{finding.resource_name}`",
                f"- **Field:** `{finding.affected_field or 'n/a'}`",
                f"- **Why:** {finding.impact}",
                f"- **What changed:** {finding.remediation}",
                "",
                "```",
                finding.safer_example or "See remediation guidance above.",
                "```",
            ]
        )
