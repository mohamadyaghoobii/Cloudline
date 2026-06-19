from __future__ import annotations

from app.schemas import CloudResource
from app.services.rules.base import (
    Detail,
    SENSITIVE_PORT_NAMES,
    contains,
    exposed_ports,
    rule,
    type_matches,
)

GENERIC = ["generic"]


@rule(
    id="generic.public-admin-port",
    title="Public exposure of an administrative or database port",
    category="Network Exposure",
    severity="critical",
    providers=GENERIC,
    description="Detects generic resources exposing sensitive ports to the public internet.",
)
def public_admin_port(resource: CloudResource) -> Detail | None:
    if resource.public:
        hits = exposed_ports(resource)
        if hits:
            names = ", ".join(SENSITIVE_PORT_NAMES[p] for p in sorted(hits))
            return Detail(
                description=f"{resource.name} exposes {names} to the public internet.",
                impact="Public administrative and database ports invite brute force, exploitation, and data exposure.",
                remediation="Restrict access to trusted networks, a VPN, or a bastion and close unused ports.",
                safer_example='"allowed_cidrs": ["10.0.0.0/8"]',
                affected_field="ingress",
                confidence=0.85,
            )
    return None


@rule(
    id="generic.public-ip",
    title="Resource is exposed to the public internet",
    category="Network Exposure",
    severity="high",
    providers=GENERIC,
    description="Detects generic resources with public exposure indicators.",
)
def public_ip(resource: CloudResource) -> Detail | None:
    if resource.public and not exposed_ports(resource) and not type_matches(resource, ["bucket", "storage", "database", "sql"]):
        return Detail(
            description=f"{resource.name} has public exposure indicators.",
            impact="Internet-facing resources widen the attack surface and should be justified and protected.",
            remediation="Move the resource behind a private network and expose only what must be public, with TLS.",
            affected_field="public",
            confidence=0.6,
        )
    return None


@rule(
    id="generic.public-object-storage",
    title="Object storage is publicly accessible",
    category="Storage Exposure",
    severity="high",
    providers=GENERIC,
    description="Detects generic object storage with public access.",
)
def public_object_storage(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["bucket", "storage", "blob", "object"]) and resource.public:
        return Detail(
            description=f"{resource.name} is publicly accessible object storage.",
            impact="Public object storage can leak application data, backups, logs, and customer content.",
            remediation="Disable public access and serve content through signed URLs or a controlled CDN origin.",
            safer_example='"public_access": false',
            affected_field="public_access",
            confidence=0.82,
        )
    return None


@rule(
    id="generic.public-database",
    title="Database is publicly reachable",
    category="Database Exposure",
    severity="critical",
    providers=GENERIC,
    description="Detects generic databases with public exposure.",
)
def public_database(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["database", "db", "sql", "postgres", "mysql", "mongo", "redis"]) and resource.public:
        return Detail(
            description=f"{resource.name} appears to be publicly reachable.",
            impact="Public databases create direct data-breach risk and widen the credential attack surface.",
            remediation="Place databases on a private network and reach them through the application tier only.",
            safer_example='"public": false',
            affected_field="public",
            confidence=0.85,
        )
    return None


@rule(
    id="generic.broad-identity-policy",
    title="Identity policy is overly permissive",
    category="IAM & Permissions",
    severity="high",
    providers=GENERIC,
    description="Detects generic identity policies with wildcard or administrator access.",
)
def broad_identity_policy(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["iam", "policy", "role", "binding", "permission"]) and contains(
        resource, ['"*"', "admin", "owner", "*:*"]
    ):
        return Detail(
            description=f"{resource.name} grants broad or wildcard permissions.",
            impact="Overly broad identity policies maximize blast radius if a principal is compromised.",
            remediation="Apply least privilege with scoped actions, resources, and conditions.",
            safer_example='"actions": ["read"], "resources": ["app/*"]',
            affected_field="policy",
            confidence=0.66,
        )
    return None


@rule(
    id="generic.missing-region-metadata",
    title="Resource is missing region or account metadata",
    category="Maintainability",
    severity="info",
    providers=GENERIC,
    description="Detects generic resources with no region or account identifier for traceability.",
)
def missing_region_metadata(resource: CloudResource) -> Detail | None:
    if resource.resource_type != "unknown" and not resource.region and not resource.account:
        return Detail(
            description=f"{resource.name} has no region or account metadata.",
            impact="Missing location and account metadata makes triage, routing, and ownership harder.",
            remediation="Include region and account or project identifiers in inventory exports.",
            affected_field="region",
            confidence=0.5,
        )
    return None
