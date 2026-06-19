from __future__ import annotations

from app.schemas import CloudResource
from app.services.rules.base import (
    Detail,
    SENSITIVE_PORT_NAMES,
    blob,
    contains,
    exposed_ports,
    ports,
    rule,
    type_matches,
)

AWS = ["aws"]

NETWORK_TYPES = ["security_group", "securitygroup", "security_group_rule"]
LB_TYPES = ["lb", "elb", "load_balancer", "loadbalancer", "alb", "nlb"]
DB_TYPES = ["db_instance", "rds", "aurora", "dynamodb", "redshift", "elasticache", "documentdb"]
COMPUTE_TYPES = ["instance", "ec2", "launch_template", "launch_configuration"]


@rule(
    id="aws.sg-public-sensitive-port",
    title="Security group exposes a sensitive port to the internet",
    category="Network Exposure",
    severity="critical",
    providers=AWS,
    description="Detects AWS security group ingress from 0.0.0.0/0 on sensitive administrative or database ports.",
)
def sg_public_sensitive_port(resource: CloudResource) -> Detail | None:
    if not type_matches(resource, NETWORK_TYPES) or not resource.public:
        return None
    hits = exposed_ports(resource)
    if hits:
        names = ", ".join(SENSITIVE_PORT_NAMES[p] for p in sorted(hits))
        return Detail(
            description=f"{resource.name} allows ingress from 0.0.0.0/0 to {names}.",
            impact="Public administrative and database ports invite brute force, exploitation, and direct data exposure.",
            remediation="Restrict ingress to trusted CIDR ranges, private subnets, a VPN, or a managed bastion.",
            safer_example='"cidr_blocks": ["10.0.0.0/8"]',
            affected_field="ingress.cidr_blocks",
            confidence=0.93,
            references=["https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"],
        )
    return None


@rule(
    id="aws.sg-public-ingress",
    title="Security group allows broad public ingress",
    category="Network Exposure",
    severity="high",
    providers=AWS,
    description="Detects AWS security group ingress open to 0.0.0.0/0 without a clear sensitive port.",
)
def sg_public_ingress(resource: CloudResource) -> Detail | None:
    if type_matches(resource, NETWORK_TYPES) and resource.public and not exposed_ports(resource):
        if "egress" in resource.resource_type.lower():
            return None
        return Detail(
            description=f"{resource.name} allows ingress from the public internet.",
            impact="Broad public ingress increases attack surface even when the listening service is not yet known.",
            remediation="Scope ingress rules to the specific ports and source ranges that actually need access.",
            safer_example='"cidr_blocks": ["10.0.0.0/8"]',
            affected_field="ingress.cidr_blocks",
            confidence=0.78,
        )
    return None


@rule(
    id="aws.public-load-balancer",
    title="Internet-facing load balancer detected",
    category="Network Exposure",
    severity="medium",
    providers=AWS,
    description="Detects internet-facing load balancers that should be reviewed for TLS and WAF coverage.",
)
def public_load_balancer(resource: CloudResource) -> Detail | None:
    if type_matches(resource, LB_TYPES) and resource.public:
        return Detail(
            description=f"{resource.name} is internet-facing.",
            impact="Internet-facing load balancers must terminate TLS and sit behind protective controls or they widen exposure.",
            remediation="Confirm HTTPS listeners, modern TLS policies, and WAF coverage, or make the balancer internal.",
            safer_example='"scheme": "internal"',
            affected_field="scheme",
            confidence=0.6,
        )
    return None


@rule(
    id="aws.s3-public",
    title="S3 bucket is publicly accessible",
    category="Storage Exposure",
    severity="high",
    providers=AWS,
    description="Detects S3 buckets with public ACLs, public policies, or block-public-access disabled.",
)
def s3_public(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["s3", "bucket"]) and resource.public:
        return Detail(
            description=f"{resource.name} has public access indicators on the bucket.",
            impact="Public S3 buckets leak application data, backups, logs, and customer content.",
            remediation="Enable Block Public Access at the account and bucket level and serve content through signed URLs or CloudFront.",
            safer_example='"block_public_access": true, "public_access": false',
            affected_field="public_access",
            confidence=0.88,
        )
    return None


@rule(
    id="aws.s3-no-versioning",
    title="S3 bucket has no versioning",
    category="Backup & Recovery",
    severity="low",
    providers=AWS,
    description="Detects S3 buckets without versioning, reducing recovery from deletion or ransomware.",
)
def s3_no_versioning(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["s3", "bucket"]):
        raw = resource.raw
        if raw.get("versioning") in (False, "Disabled", "disabled") or (
            "versioning" not in raw and "versioning_enabled" not in raw and raw.get("versioning_enabled") is not True
        ):
            if raw.get("versioning_enabled") is True or raw.get("versioning") is True:
                return None
            return Detail(
                description=f"{resource.name} does not have versioning enabled.",
                impact="Without versioning, accidental or malicious deletion is unrecoverable.",
                remediation="Enable bucket versioning and pair it with lifecycle rules for old versions.",
                safer_example='"versioning_enabled": true',
                affected_field="versioning",
                confidence=0.55,
            )
    return None


@rule(
    id="aws.iam-wildcard",
    title="IAM policy grants wildcard or admin access",
    category="IAM & Permissions",
    severity="high",
    providers=AWS,
    description="Detects IAM policies with wildcard actions, wildcard resources, or AdministratorAccess.",
)
def iam_wildcard(resource: CloudResource) -> Detail | None:
    if not type_matches(resource, ["iam", "policy", "role"]):
        return None
    text = blob(resource)
    signals = ['"action": "*"', '"resource": "*"', '"*:*"', "administratoraccess", '"action":"*"', '"resource":"*"']
    if any(signal in text for signal in signals):
        return Detail(
            description=f"{resource.name} grants wildcard actions, wildcard resources, or administrator access.",
            impact="Wildcard IAM access maximizes blast radius if a principal or workload is compromised.",
            remediation="Replace wildcards with least-privilege actions scoped to specific resources and conditions.",
            safer_example='"Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::app-bucket/*"]',
            affected_field="policy",
            confidence=0.86,
        )
    return None


@rule(
    id="aws.iam-broad-trust",
    title="IAM trust policy allows broad assume-role",
    category="IAM & Permissions",
    severity="high",
    providers=AWS,
    description="Detects assume-role trust policies that allow any principal.",
)
def iam_broad_trust(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["iam", "role"]) and contains(resource, ['"principal": "*"', '"principal":{"aws":"*"}', '"aws": "*"']):
        return Detail(
            description=f"{resource.name} can be assumed by any AWS principal.",
            impact="A wildcard trust policy lets unintended accounts assume the role and inherit its permissions.",
            remediation="Restrict the trust policy to specific accounts, roles, or external IDs.",
            safer_example='"Principal": { "AWS": "arn:aws:iam::123456789012:root" }',
            affected_field="assume_role_policy",
            confidence=0.7,
        )
    return None


@rule(
    id="aws.rds-public",
    title="RDS database is publicly accessible",
    category="Database Exposure",
    severity="critical",
    providers=AWS,
    description="Detects RDS or other managed databases with public accessibility enabled.",
)
def rds_public(resource: CloudResource) -> Detail | None:
    if type_matches(resource, DB_TYPES) and resource.public:
        return Detail(
            description=f"{resource.name} is publicly accessible.",
            impact="Public databases create direct data-breach risk and expand the credential attack surface.",
            remediation="Set publicly_accessible to false, place the database in private subnets, and reach it through the application tier.",
            safer_example='"publicly_accessible": false',
            affected_field="publicly_accessible",
            confidence=0.9,
        )
    return None


@rule(
    id="aws.rds-no-backup",
    title="RDS database has no backup retention",
    category="Backup & Recovery",
    severity="medium",
    providers=AWS,
    description="Detects RDS instances with backup retention disabled or set to zero.",
)
def rds_no_backup(resource: CloudResource) -> Detail | None:
    if type_matches(resource, DB_TYPES):
        retention = resource.raw.get("backup_retention_period")
        if retention in (0, "0") or resource.raw.get("backups_enabled") is False:
            return Detail(
                description=f"{resource.name} has automated backups disabled.",
                impact="Without backups, data loss from corruption, deletion, or ransomware is unrecoverable.",
                remediation="Set a backup retention period of at least 7 days and verify restore procedures.",
                safer_example='"backup_retention_period": 7',
                affected_field="backup_retention_period",
                confidence=0.8,
            )
    return None


@rule(
    id="aws.rds-no-deletion-protection",
    title="RDS database has deletion protection disabled",
    category="Database Exposure",
    severity="low",
    providers=AWS,
    description="Detects RDS instances without deletion protection.",
)
def rds_no_deletion_protection(resource: CloudResource) -> Detail | None:
    if type_matches(resource, DB_TYPES) and resource.raw.get("deletion_protection") is False:
        return Detail(
            description=f"{resource.name} does not have deletion protection enabled.",
            impact="Production databases can be destroyed by a single accidental or malicious delete.",
            remediation="Enable deletion protection on production databases.",
            safer_example='"deletion_protection": true',
            affected_field="deletion_protection",
            confidence=0.7,
        )
    return None


@rule(
    id="aws.ec2-imdsv1",
    title="EC2 instance allows IMDSv1",
    category="Compute",
    severity="medium",
    providers=AWS,
    description="Detects EC2 instances that do not require IMDSv2, exposing instance credentials to SSRF.",
)
def ec2_imdsv1(resource: CloudResource) -> Detail | None:
    if type_matches(resource, COMPUTE_TYPES):
        metadata = resource.raw.get("metadata_options")
        http_tokens = str(resource.raw.get("http_tokens", "")).lower()
        if isinstance(metadata, dict):
            http_tokens = str(metadata.get("http_tokens", http_tokens)).lower()
        if http_tokens == "optional" or resource.raw.get("imdsv2_required") is False:
            return Detail(
                description=f"{resource.name} allows IMDSv1 (instance metadata tokens are optional).",
                impact="IMDSv1 lets SSRF vulnerabilities steal instance role credentials.",
                remediation="Require IMDSv2 by setting instance metadata http_tokens to required.",
                safer_example='"http_tokens": "required"',
                affected_field="metadata_options.http_tokens",
                confidence=0.78,
            )
    return None


@rule(
    id="aws.ec2-public-ip",
    title="EC2 instance has a public IP",
    category="Network Exposure",
    severity="medium",
    providers=AWS,
    description="Detects EC2 instances assigned a public IP address.",
)
def ec2_public_ip(resource: CloudResource) -> Detail | None:
    if type_matches(resource, COMPUTE_TYPES) and (
        resource.raw.get("associate_public_ip_address") is True or resource.raw.get("public_ip")
    ):
        return Detail(
            description=f"{resource.name} is assigned a public IP address.",
            impact="Public IPs put instances directly on the internet, increasing exposure to scanning and exploitation.",
            remediation="Place instances in private subnets and reach them through a load balancer, NAT, or bastion.",
            safer_example='"associate_public_ip_address": false',
            affected_field="associate_public_ip_address",
            confidence=0.62,
        )
    return None


@rule(
    id="aws.cloudtrail-missing",
    title="CloudTrail is disabled",
    category="Logging & Monitoring",
    severity="high",
    providers=AWS,
    description="Detects CloudTrail trails that are present but not enabled.",
)
def cloudtrail_missing(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["cloudtrail", "trail"]):
        enabled = resource.raw.get("enabled")
        is_logging = resource.raw.get("is_logging")
        if enabled is False or is_logging is False:
            return Detail(
                description=f"{resource.name} is not actively logging.",
                impact="Without CloudTrail, account activity is not recorded and incidents cannot be reconstructed.",
                remediation="Enable a multi-region CloudTrail with log file validation and centralized storage.",
                safer_example='"enabled": true, "is_multi_region_trail": true',
                affected_field="enabled",
                confidence=0.85,
            )
    return None
