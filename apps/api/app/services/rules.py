from typing import Any
from app.schemas import CloudResource, Finding, RuleInfo

SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 9200, 27017, 1433, 1521}

RULES = [
    RuleInfo(id="cloud.public-sensitive-port", title="Sensitive service exposed to the internet", category="Network Exposure", severity="critical", providers=["aws", "azure", "gcp", "generic"], description="Detects security groups or firewall rules that expose sensitive ports to the public internet."),
    RuleInfo(id="cloud.public-storage", title="Storage resource appears public", category="Storage", severity="high", providers=["aws", "azure", "gcp", "generic"], description="Detects storage buckets or accounts with public access indicators."),
    RuleInfo(id="cloud.missing-encryption", title="Encryption is missing or unclear", category="Encryption", severity="medium", providers=["aws", "azure", "gcp", "generic"], description="Detects storage, database, or disk resources without clear encryption settings."),
    RuleInfo(id="cloud.broad-iam", title="Broad IAM permissions detected", category="IAM & Permissions", severity="high", providers=["aws", "azure", "gcp", "generic"], description="Detects administrator, owner, wildcard actions, or wildcard resources."),
    RuleInfo(id="cloud.public-database", title="Database appears publicly reachable", category="Database", severity="critical", providers=["aws", "azure", "gcp", "generic"], description="Detects public database exposure signals."),
    RuleInfo(id="cloud.missing-logs", title="Logging is not enabled", category="Logging & Monitoring", severity="medium", providers=["aws", "azure", "gcp", "generic"], description="Detects resources without logging or audit trail signals."),
    RuleInfo(id="cloud.missing-tags", title="Ownership tags are missing", category="Cost & Hygiene", severity="low", providers=["aws", "azure", "gcp", "generic"], description="Detects resources without owner, environment, or application tags."),
]


def evaluate(resources: list[CloudResource]) -> list[Finding]:
    findings: list[Finding] = []
    for resource in resources:
        findings.extend(_network_findings(resource))
        findings.extend(_storage_findings(resource))
        findings.extend(_encryption_findings(resource))
        findings.extend(_iam_findings(resource))
        findings.extend(_database_findings(resource))
        findings.extend(_logging_findings(resource))
        findings.extend(_tagging_findings(resource))
    return findings


def _network_findings(resource: CloudResource) -> list[Finding]:
    raw = resource.raw
    blob = _blob(raw)
    findings: list[Finding] = []
    ports = _ports(raw)
    is_network_rule = any(token in resource.resource_type.lower() for token in ["security", "firewall", "nsg", "rule"])
    if is_network_rule and resource.public and (not ports or SENSITIVE_PORTS.intersection(ports)):
        port_text = ", ".join(str(p) for p in sorted(SENSITIVE_PORTS.intersection(ports))) if ports else "sensitive ports"
        findings.append(_finding(
            "cloud.public-sensitive-port",
            "Sensitive service exposed to the internet",
            "critical",
            "Network Exposure",
            resource,
            "ingress.cidr_blocks",
            f"{resource.name} allows public access to {port_text}.",
            "Public administrative or database ports can expose infrastructure to brute force, exploitation, and accidental data exposure.",
            "Restrict ingress to trusted CIDR ranges, private networks, VPN ranges, or a managed bastion pattern.",
            "cidr_blocks = [\"10.0.0.0/8\"]",
            0.92,
        ))
    if "default" in blob and "network" in blob and resource.provider == "gcp":
        findings.append(_finding(
            "cloud.default-network",
            "Default network usage detected",
            "medium",
            "Network Exposure",
            resource,
            "network",
            f"{resource.name} appears to use a default cloud network.",
            "Default networks often contain permissive baseline rules and weak segmentation.",
            "Use purpose-built VPCs, explicit subnets, and scoped firewall policies.",
            "network = \"projects/example/global/networks/prod-private\"",
            0.75,
        ))
    return findings


def _storage_findings(resource: CloudResource) -> list[Finding]:
    rtype = resource.resource_type.lower()
    if any(token in rtype for token in ["bucket", "storage", "blob"] ) and resource.public:
        return [_finding(
            "cloud.public-storage",
            "Storage resource appears public",
            "high",
            "Storage",
            resource,
            "public_access",
            f"{resource.name} contains public access indicators.",
            "Public storage can leak application data, backups, logs, artifacts, or customer content.",
            "Disable public access, require private ACLs, and expose content through signed URLs or a controlled CDN origin.",
            "public_access = false",
            0.88,
        )]
    return []


def _encryption_findings(resource: CloudResource) -> list[Finding]:
    rtype = resource.resource_type.lower()
    encryption_relevant = any(token in rtype for token in ["bucket", "storage", "disk", "volume", "database", "rds", "sql", "kms", "queue"])
    if encryption_relevant and resource.encrypted is False:
        return [_finding(
            "cloud.missing-encryption",
            "Encryption is missing or disabled",
            "medium",
            "Encryption",
            resource,
            "encryption",
            f"{resource.name} does not show encryption enabled.",
            "Unencrypted data at rest increases breach impact and can violate internal or regulatory requirements.",
            "Enable provider-managed or customer-managed encryption keys for this resource.",
            "encrypted = true",
            0.84,
        )]
    return []


def _iam_findings(resource: CloudResource) -> list[Finding]:
    blob = _blob(resource.raw)
    rtype = resource.resource_type.lower()
    if any(token in rtype for token in ["iam", "policy", "role", "binding"]) and any(token in blob for token in ["administrator", "owner", "*:*", "\"action\": \"*\"", "\"resource\": \"*\"", "roles/owner"]):
        return [_finding(
            "cloud.broad-iam",
            "Broad IAM permissions detected",
            "high",
            "IAM & Permissions",
            resource,
            "policy",
            f"{resource.name} appears to grant broad administrative access.",
            "Overly broad IAM access increases blast radius if a principal or workload is compromised.",
            "Replace broad permissions with least-privilege actions, scoped resources, and separate roles per workload.",
            "actions = [\"s3:GetObject\"]",
            0.86,
        )]
    return []


def _database_findings(resource: CloudResource) -> list[Finding]:
    rtype = resource.resource_type.lower()
    if any(token in rtype for token in ["database", "rds", "sql", "postgres", "mysql", "mongodb"]) and resource.public:
        return [_finding(
            "cloud.public-database",
            "Database appears publicly reachable",
            "critical",
            "Database",
            resource,
            "publicly_accessible",
            f"{resource.name} has public exposure indicators.",
            "Public database exposure creates direct data breach risk and increases credential attack surface.",
            "Place databases in private subnets, remove public IPs, and restrict access through application tiers or private endpoints.",
            "publicly_accessible = false",
            0.9,
        )]
    return []


def _logging_findings(resource: CloudResource) -> list[Finding]:
    raw = resource.raw
    blob = _blob(raw)
    if any(token in resource.resource_type.lower() for token in ["bucket", "load_balancer", "database", "firewall", "security"]):
        if "logging" not in blob and "audit" not in blob and raw.get("logging_enabled") is not True:
            return [_finding(
                "cloud.missing-logs",
                "Logging is not enabled",
                "medium",
                "Logging & Monitoring",
                resource,
                "logging",
                f"{resource.name} does not show logging or audit trail settings.",
                "Missing logs reduce incident response quality and make exposure harder to investigate.",
                "Enable access logs, audit logs, and centralized log retention for this resource.",
                "logging_enabled = true",
                0.7,
            )]
    return []


def _tagging_findings(resource: CloudResource) -> list[Finding]:
    tags = resource.raw.get("tags") or resource.raw.get("labels") or {}
    if isinstance(tags, dict):
        lowered = {str(k).lower(): v for k, v in tags.items()}
        if not any(key in lowered for key in ["owner", "team", "application", "app", "environment", "env"]):
            return [_finding(
                "cloud.missing-tags",
                "Ownership tags are missing",
                "low",
                "Cost & Hygiene",
                resource,
                "tags",
                f"{resource.name} has no clear ownership or environment tags.",
                "Missing ownership metadata slows incident handling, cleanup, cost control, and risk triage.",
                "Add owner, environment, application, and data-classification tags.",
                "tags = { owner = \"platform\", environment = \"prod\" }",
                0.68,
            )]
    return []


def _finding(rule_id: str, title: str, severity: str, category: str, resource: CloudResource, field: str, description: str, impact: str, remediation: str, safer: str, confidence: float) -> Finding:
    return Finding(
        id=rule_id,
        title=title,
        severity=severity,
        status="fail" if severity in {"critical", "high", "medium"} else "warn",
        category=category,
        provider=resource.provider,
        resource_type=resource.resource_type,
        resource_name=resource.name,
        affected_field=field,
        description=description,
        impact=impact,
        remediation=remediation,
        safer_example=safer,
        confidence=confidence,
        references=[],
    )


def _ports(raw: dict[str, Any]) -> set[int]:
    ports: set[int] = set()
    for key in ["port", "from_port", "to_port", "destination_port", "dest_port"]:
        value = raw.get(key)
        if isinstance(value, int):
            ports.add(value)
        if isinstance(value, str) and value.isdigit():
            ports.add(int(value))
    for key in ["ports", "allowed_ports", "destination_ports"]:
        value = raw.get(key)
        if isinstance(value, list):
            for item in value:
                if isinstance(item, int):
                    ports.add(item)
                elif isinstance(item, str) and item.isdigit():
                    ports.add(int(item))
    return ports


def _blob(raw: dict[str, Any]) -> str:
    return str(raw).lower().replace("'", '"')
