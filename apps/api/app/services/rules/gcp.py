from __future__ import annotations

from app.schemas import CloudResource
from app.services.rules.base import (
    Detail,
    SENSITIVE_PORT_NAMES,
    blob,
    contains,
    exposed_ports,
    rule,
    type_matches,
)

GCP = ["gcp"]

FIREWALL_TYPES = ["firewall", "firewalls"]
BUCKET_TYPES = ["storage.buckets", "buckets", "bucket"]
SQL_TYPES = ["cloudsql", "sql", "sqladmin", "databases"]
INSTANCE_TYPES = ["compute.instances", "instances", "instance"]
IAM_TYPES = ["iam", "policy", "binding", "bindings"]


@rule(
    id="gcp.firewall-public-sensitive-port",
    title="Firewall rule exposes a sensitive port to the internet",
    category="Network Exposure",
    severity="critical",
    providers=GCP,
    description="Detects GCP firewall rules allowing 0.0.0.0/0 on sensitive ports.",
)
def firewall_public_sensitive_port(resource: CloudResource) -> Detail | None:
    if not type_matches(resource, FIREWALL_TYPES) or not resource.public:
        return None
    hits = exposed_ports(resource)
    if hits:
        names = ", ".join(SENSITIVE_PORT_NAMES[p] for p in sorted(hits))
        return Detail(
            description=f"{resource.name} allows ingress from 0.0.0.0/0 to {names}.",
            impact="Public administrative and database ports invite brute force, exploitation, and data exposure.",
            remediation="Restrict sourceRanges to trusted networks and use IAP or a bastion for admin access.",
            safer_example='"sourceRanges": ["10.0.0.0/8"]',
            affected_field="sourceRanges",
            confidence=0.92,
        )
    return None


@rule(
    id="gcp.default-network",
    title="Resource uses the default VPC network",
    category="Network Exposure",
    severity="medium",
    providers=GCP,
    description="Detects use of the default network, which ships with permissive baseline rules.",
)
def default_network(resource: CloudResource) -> Detail | None:
    network = str(resource.raw.get("network") or "")
    if network.endswith("/default") or network == "default":
        return Detail(
            description=f"{resource.name} uses the default VPC network.",
            impact="Default networks include permissive baseline firewall rules and weak segmentation.",
            remediation="Move workloads to purpose-built VPCs with explicit subnets and scoped firewall policies.",
            safer_example='"network": "projects/app/global/networks/prod-private"',
            affected_field="network",
            confidence=0.7,
        )
    return None


@rule(
    id="gcp.compute-public-ip",
    title="Compute instance has a public IP",
    category="Network Exposure",
    severity="medium",
    providers=GCP,
    description="Detects Compute Engine instances with an external IP (access config).",
)
def compute_public_ip(resource: CloudResource) -> Detail | None:
    if type_matches(resource, INSTANCE_TYPES) and (resource.public or resource.raw.get("external_ip") or contains(resource, ["accessconfigs", "natip"])):
        return Detail(
            description=f"{resource.name} has an external IP address.",
            impact="External IPs place instances directly on the internet and widen the attack surface.",
            remediation="Remove the external IP and use Cloud NAT, IAP, or a bastion for outbound and admin access.",
            safer_example='"access_config": []',
            affected_field="access_config",
            confidence=0.6,
        )
    return None


@rule(
    id="gcp.gcs-public",
    title="GCS bucket is publicly accessible",
    category="Storage Exposure",
    severity="high",
    providers=GCP,
    description="Detects GCS buckets with allUsers or allAuthenticatedUsers bindings.",
)
def gcs_public(resource: CloudResource) -> Detail | None:
    if type_matches(resource, BUCKET_TYPES) and (resource.public or contains(resource, ["allusers", "allauthenticatedusers"])):
        return Detail(
            description=f"{resource.name} grants access to allUsers or allAuthenticatedUsers.",
            impact="Public GCS buckets leak application data, backups, logs, and customer content.",
            remediation="Remove public IAM bindings, enable uniform bucket-level access, and use signed URLs.",
            safer_example='"uniform_bucket_level_access": true',
            affected_field="iam_bindings",
            confidence=0.88,
        )
    return None


@rule(
    id="gcp.gcs-no-uniform-access",
    title="GCS bucket has no uniform bucket-level access",
    category="Storage Exposure",
    severity="low",
    providers=GCP,
    description="Detects GCS buckets that still rely on object ACLs instead of uniform access.",
)
def gcs_no_uniform_access(resource: CloudResource) -> Detail | None:
    if type_matches(resource, BUCKET_TYPES) and resource.raw.get("uniform_bucket_level_access") is False:
        return Detail(
            description=f"{resource.name} does not enforce uniform bucket-level access.",
            impact="Per-object ACLs make access hard to reason about and easy to misconfigure.",
            remediation="Enable uniform bucket-level access and manage permissions through IAM only.",
            safer_example='"uniform_bucket_level_access": true',
            affected_field="uniform_bucket_level_access",
            confidence=0.6,
        )
    return None


@rule(
    id="gcp.cloudsql-public",
    title="Cloud SQL instance is publicly reachable",
    category="Database Exposure",
    severity="critical",
    providers=GCP,
    description="Detects Cloud SQL instances with public IP or 0.0.0.0/0 authorized networks.",
)
def cloudsql_public(resource: CloudResource) -> Detail | None:
    if type_matches(resource, SQL_TYPES) and (resource.public or resource.raw.get("ipv4_enabled") is True):
        return Detail(
            description=f"{resource.name} is reachable from public networks.",
            impact="Public Cloud SQL instances create direct data-breach risk and widen credential exposure.",
            remediation="Disable the public IP, use private services access, and scope authorized networks.",
            safer_example='"ipv4_enabled": false, "authorized_networks": []',
            affected_field="ip_configuration",
            confidence=0.88,
        )
    return None


@rule(
    id="gcp.primitive-role",
    title="Primitive Owner or Editor role used broadly",
    category="IAM & Permissions",
    severity="high",
    providers=GCP,
    description="Detects IAM bindings using primitive roles/owner or roles/editor.",
)
def primitive_role(resource: CloudResource) -> Detail | None:
    if type_matches(resource, IAM_TYPES) and contains(resource, ["roles/owner", "roles/editor"]):
        return Detail(
            description=f"{resource.name} grants a primitive Owner or Editor role.",
            impact="Primitive roles grant wide permissions across the project and are hard to audit.",
            remediation="Replace primitive roles with predefined or custom roles scoped to specific services.",
            safer_example='"role": "roles/storage.objectViewer"',
            affected_field="bindings",
            confidence=0.82,
        )
    return None


@rule(
    id="gcp.public-iam-binding",
    title="IAM binding grants access to all users",
    category="IAM & Permissions",
    severity="high",
    providers=GCP,
    description="Detects IAM bindings with allUsers or allAuthenticatedUsers members.",
)
def public_iam_binding(resource: CloudResource) -> Detail | None:
    if type_matches(resource, IAM_TYPES) and contains(resource, ["allusers", "allauthenticatedusers"]):
        return Detail(
            description=f"{resource.name} binds a role to allUsers or allAuthenticatedUsers.",
            impact="Public IAM bindings expose resources to anyone on the internet.",
            remediation="Remove public members and grant access to specific principals or groups.",
            safer_example='"members": ["group:platform@example.com"]',
            affected_field="bindings.members",
            confidence=0.85,
        )
    return None
