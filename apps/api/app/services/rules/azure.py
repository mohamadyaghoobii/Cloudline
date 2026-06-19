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

AZURE = ["azure"]

NSG_TYPES = ["networksecuritygroups", "securityrules", "nsg"]
STORAGE_TYPES = ["storageaccounts", "storage", "blob"]
DB_TYPES = ["sqlserver", "sql/servers", "databases", "cosmosdb", "postgresql", "mysql", "mariadb"]
VM_TYPES = ["virtualmachines", "compute/virtualmachines", "vm"]


@rule(
    id="azure.nsg-public-sensitive-port",
    title="NSG rule exposes a sensitive port to the internet",
    category="Network Exposure",
    severity="critical",
    providers=AZURE,
    description="Detects Azure NSG rules allowing 0.0.0.0/0 inbound on sensitive ports.",
)
def nsg_public_sensitive_port(resource: CloudResource) -> Detail | None:
    if not type_matches(resource, NSG_TYPES) or not resource.public:
        return None
    hits = exposed_ports(resource)
    if hits:
        names = ", ".join(SENSITIVE_PORT_NAMES[p] for p in sorted(hits))
        return Detail(
            description=f"{resource.name} allows inbound traffic from any source to {names}.",
            impact="Public administrative and database ports invite brute force, exploitation, and data exposure.",
            remediation="Restrict the source to specific address prefixes, an Azure Bastion, or a private network.",
            safer_example='"source_address_prefix": "10.0.0.0/8"',
            affected_field="source_address_prefix",
            confidence=0.92,
        )
    return None


@rule(
    id="azure.vm-public-ip",
    title="Virtual machine has a public IP",
    category="Network Exposure",
    severity="medium",
    providers=AZURE,
    description="Detects Azure VMs assigned a public IP.",
)
def vm_public_ip(resource: CloudResource) -> Detail | None:
    if type_matches(resource, VM_TYPES) and (resource.public or resource.raw.get("public_ip")):
        return Detail(
            description=f"{resource.name} has a public IP assigned.",
            impact="Public IPs place VMs directly on the internet and widen the attack surface.",
            remediation="Remove the public IP and reach the VM through a load balancer, Bastion, or private endpoint.",
            safer_example='"public_ip": null',
            affected_field="public_ip",
            confidence=0.62,
        )
    return None


@rule(
    id="azure.storage-public",
    title="Storage account allows public blob access",
    category="Storage Exposure",
    severity="high",
    providers=AZURE,
    description="Detects Azure storage accounts permitting public blob access or public network access.",
)
def storage_public(resource: CloudResource) -> Detail | None:
    if type_matches(resource, STORAGE_TYPES) and resource.public:
        return Detail(
            description=f"{resource.name} allows public blob or network access.",
            impact="Public storage accounts can leak application data, backups, and customer content.",
            remediation="Disable public blob access, restrict network rules, and use private endpoints with SAS scoping.",
            safer_example='"allow_blob_public_access": false, "public_network_access": "Disabled"',
            affected_field="allow_blob_public_access",
            confidence=0.86,
        )
    return None


@rule(
    id="azure.storage-no-soft-delete",
    title="Storage account has no soft delete",
    category="Backup & Recovery",
    severity="low",
    providers=AZURE,
    description="Detects Azure storage accounts without blob soft delete or versioning.",
)
def storage_no_soft_delete(resource: CloudResource) -> Detail | None:
    if type_matches(resource, STORAGE_TYPES):
        if resource.raw.get("soft_delete_enabled") is False or resource.raw.get("versioning_enabled") is False:
            return Detail(
                description=f"{resource.name} does not have soft delete or versioning enabled.",
                impact="Without soft delete, accidental or malicious blob deletion is unrecoverable.",
                remediation="Enable blob soft delete and versioning with an adequate retention window.",
                safer_example='"soft_delete_enabled": true',
                affected_field="soft_delete_enabled",
                confidence=0.6,
            )
    return None


@rule(
    id="azure.broad-role-assignment",
    title="Owner or Contributor assigned at broad scope",
    category="IAM & Permissions",
    severity="high",
    providers=AZURE,
    description="Detects Owner or Contributor role assignments at subscription or management-group scope.",
)
def broad_role_assignment(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["roleassignments", "authorization"]):
        role = str(resource.raw.get("role") or resource.raw.get("role_definition_name") or "").lower()
        scope = str(resource.raw.get("scope") or "").lower()
        if role in {"owner", "contributor"} and ("subscription" in scope or "managementgroup" in scope or scope in {"/", ""}):
            return Detail(
                description=f"{resource.name} grants {role.title()} at a broad scope.",
                impact="Broad Owner or Contributor assignments give wide control over many resources.",
                remediation="Use least-privilege built-in or custom roles scoped to resource groups or resources.",
                safer_example='"role": "Reader", "scope": "/subscriptions/.../resourceGroups/app"',
                affected_field="role",
                confidence=0.82,
            )
    return None


@rule(
    id="azure.keyvault-public",
    title="Key Vault allows public network access",
    category="IAM & Permissions",
    severity="high",
    providers=AZURE,
    description="Detects Azure Key Vaults reachable from public networks.",
)
def keyvault_public(resource: CloudResource) -> Detail | None:
    if type_matches(resource, ["keyvault", "vaults"]) and resource.public:
        return Detail(
            description=f"{resource.name} is reachable from public networks.",
            impact="Publicly reachable Key Vaults expand the attack surface for secrets, keys, and certificates.",
            remediation="Set the Key Vault network default action to Deny and use private endpoints with firewall rules.",
            safer_example='"public_network_access": "Disabled", "default_action": "Deny"',
            affected_field="public_network_access",
            confidence=0.8,
        )
    return None


@rule(
    id="azure.sql-public",
    title="Azure SQL database is publicly reachable",
    category="Database Exposure",
    severity="critical",
    providers=AZURE,
    description="Detects Azure SQL or managed databases that allow public access.",
)
def sql_public(resource: CloudResource) -> Detail | None:
    if type_matches(resource, DB_TYPES) and resource.public:
        return Detail(
            description=f"{resource.name} permits public network access.",
            impact="Public databases create direct data-breach risk and widen the credential attack surface.",
            remediation="Disable public network access and use private endpoints with scoped firewall rules.",
            safer_example='"public_network_access": "Disabled"',
            affected_field="public_network_access",
            confidence=0.88,
        )
    return None


@rule(
    id="azure.missing-diagnostics",
    title="Diagnostic settings are not configured",
    category="Logging & Monitoring",
    severity="medium",
    providers=AZURE,
    description="Detects Azure resources without diagnostic settings or activity log retention.",
)
def missing_diagnostics(resource: CloudResource) -> Detail | None:
    if type_matches(resource, STORAGE_TYPES + DB_TYPES + ["keyvault"]):
        if resource.raw.get("diagnostic_settings") is False or resource.logging_enabled is False:
            return Detail(
                description=f"{resource.name} has no diagnostic settings configured.",
                impact="Without diagnostics, security and operational events are not retained for investigation.",
                remediation="Send diagnostic logs to a Log Analytics workspace with adequate retention.",
                safer_example='"diagnostic_settings": true',
                affected_field="diagnostic_settings",
                confidence=0.65,
            )
    return None
