from __future__ import annotations

import re

from app.schemas import CloudResource
from app.services.rules.base import (
    Detail,
    blob,
    contains,
    has_tag,
    rule,
    type_matches,
)

ALL = ["aws", "azure", "gcp", "generic"]

ENCRYPTABLE = ["bucket", "storage", "blob", "disk", "volume", "database", "rds", "sql", "queue", "topic", "filesystem"]
LOGGABLE = ["bucket", "storage", "load_balancer", "lb", "database", "rds", "sql", "firewall", "security", "nsg", "vpc", "network"]

SECRET_PATTERNS = [
    re.compile(r"akia[0-9a-z]{16}", re.IGNORECASE),
    re.compile(r"aws_secret_access_key", re.IGNORECASE),
    re.compile(r"-----begin [a-z ]*private key-----", re.IGNORECASE),
    re.compile(r"(password|passwd|secret|api[_-]?key|token)\"?\s*[:=]\s*\"?[^\s\"]{8,}", re.IGNORECASE),
]
SECRET_ALLOW = ("***", "redacted", "changeme", "<", "example", "placeholder", "dummy")


@rule(
    id="common.missing-encryption",
    title="Encryption at rest is not enabled",
    category="Encryption",
    severity="medium",
    providers=ALL,
    description="Detects storage, disk, and database resources without encryption at rest.",
    strict_bump=True,
)
def missing_encryption(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ENCRYPTABLE) and resource.encrypted is False:
        return Detail(
            description=f"{resource.name} does not have encryption at rest enabled.",
            impact="Unencrypted data at rest increases breach impact and can violate internal or regulatory requirements.",
            remediation="Enable provider-managed or customer-managed encryption keys for this resource.",
            safer_example='"encrypted": true',
            affected_field="encryption",
            confidence=0.84,
        )
    return None


@rule(
    id="common.missing-logging",
    title="Logging or audit trail is not enabled",
    category="Logging & Monitoring",
    severity="medium",
    providers=ALL,
    description="Detects exposable resources without access, audit, or diagnostic logging.",
)
def missing_logging(resource: CloudResource) -> Detail | None:
    if type_matches(resource, LOGGABLE) and resource.logging_enabled is False:
        return Detail(
            description=f"{resource.name} does not have logging or audit settings enabled.",
            impact="Missing logs reduce incident response quality and make exposure harder to investigate.",
            remediation="Enable access logs, audit logs, or diagnostic settings with centralized retention.",
            safer_example='"logging_enabled": true',
            affected_field="logging",
            confidence=0.7,
        )
    return None


@rule(
    id="common.missing-ownership-tags",
    title="Ownership tags are missing",
    category="Tags & Ownership",
    severity="low",
    providers=ALL,
    description="Detects resources without owner, team, environment, or application tags.",
    strict_bump=True,
)
def missing_ownership_tags(resource: CloudResource) -> Detail | None:
    if resource.resource_type == "unknown":
        return None
    if not has_tag(resource, ["owner", "team", "application", "app", "environment", "env", "service"]):
        return Detail(
            description=f"{resource.name} has no owner, team, environment, or application tags.",
            impact="Missing ownership metadata slows incident handling, cleanup, cost control, and risk triage.",
            remediation="Add owner, environment, application, and data-classification tags.",
            safer_example='"tags": { "owner": "platform", "environment": "prod" }',
            affected_field="tags",
            confidence=0.66,
        )
    return None


@rule(
    id="common.hardcoded-secret",
    title="Possible hardcoded secret in inventory metadata",
    category="Secrets",
    severity="high",
    providers=ALL,
    description="Detects secret-like values embedded in inventory metadata such as passwords, keys, or tokens.",
)
def hardcoded_secret(resource: CloudResource) -> Detail | None:
    text = blob(resource)
    for pattern in SECRET_PATTERNS:
        match = pattern.search(text)
        if match and not any(token in match.group(0).lower() for token in SECRET_ALLOW):
            return Detail(
                description=f"{resource.name} contains a value that looks like a hardcoded secret.",
                impact="Secrets stored in inventory, user data, or tags can leak credentials into logs, exports, and version control.",
                remediation="Move secrets to a managed secret store and reference them at runtime instead of embedding them.",
                safer_example='"db_password": "${secret:prod/db/password}"',
                affected_field="metadata",
                confidence=0.6,
            )
    return None


@rule(
    id="common.production-without-guardrails",
    title="Production resource is missing guardrails",
    category="Maintainability",
    severity="low",
    providers=ALL,
    description="Detects production-tagged resources that are public or unencrypted without guardrails.",
)
def production_without_guardrails(resource: CloudResource) -> Detail | None:
    env = (resource.environment or "").lower()
    if env in {"prod", "production"} and (resource.public or resource.encrypted is False):
        return Detail(
            description=f"{resource.name} is tagged production but is public or unencrypted.",
            impact="Production resources without guardrails concentrate risk on systems that handle real traffic and data.",
            remediation="Apply baseline guardrails to production: private networking, encryption, logging, and backups.",
            affected_field="environment",
            confidence=0.62,
        )
    return None
