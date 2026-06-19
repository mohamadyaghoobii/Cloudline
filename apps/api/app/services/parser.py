from __future__ import annotations

import json
from typing import Any

import yaml

from app.schemas import CloudResource, Provider

PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}

AWS_SIGNALS = (
    "aws_", "arn:aws", "security_group", "securitygroup", "s3", "ec2", "rds",
    "cloudtrail", "iam_", "elasticloadbalancing", "opensearch", "elasticsearch",
)
AZURE_SIGNALS = (
    "microsoft.", "networksecuritygroups", "storageaccounts", "azurerm",
    "roleassignments", "keyvault", "subscriptions/",
)
GCP_SIGNALS = (
    "compute.firewalls", "compute.googleapis", "cloudsql", "iam.googleapis",
    "storage.buckets", "roles/owner", "roles/editor", "allusers",
)

TRUE_TOKENS = {"true", "yes", "on", "enabled", "1"}
FALSE_TOKENS = {"false", "no", "off", "disabled", "none", "", "0"}


def parse_document(content: str, input_type: str = "auto") -> Any:
    text = content.strip()
    if not text:
        raise ValueError("Inventory input is empty.")
    if input_type == "json":
        return _parse_json(text)
    if input_type == "yaml":
        return _parse_yaml(text)
    try:
        return _parse_json(text)
    except ValueError:
        return _parse_yaml(text)


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Inventory is not valid JSON: {exc.msg} (line {exc.lineno}).") from exc


def _parse_yaml(text: str) -> Any:
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Inventory is not valid JSON or YAML: {exc}.") from exc
    if loaded is None:
        raise ValueError("Inventory did not contain any parseable content.")
    return loaded


def detect_provider(data: Any, requested: str | None = None) -> Provider:
    if requested and requested.lower() in {"aws", "azure", "gcp", "generic"}:
        return requested.lower()  # type: ignore[return-value]
    declared = _declared_provider(data)
    if declared:
        return declared
    blob = json.dumps(data, default=str).lower()
    scores = {
        "aws": sum(blob.count(token) for token in AWS_SIGNALS),
        "azure": sum(blob.count(token) for token in AZURE_SIGNALS),
        "gcp": sum(blob.count(token) for token in GCP_SIGNALS),
    }
    best = max(scores, key=scores.get)
    if scores[best] == 0:
        return "generic"
    return best  # type: ignore[return-value]


def _declared_provider(data: Any) -> Provider | None:
    if isinstance(data, dict):
        value = str(data.get("provider", "")).lower()
        if value in {"aws", "azure", "gcp", "generic"}:
            return value  # type: ignore[return-value]
    return None


def normalize_resources(data: Any, provider: Provider) -> list[CloudResource]:
    account = _document_account(data, provider)
    environment = _document_environment(data)
    items = _extract_items(data)
    resources: list[CloudResource] = []
    for index, (item, path) in enumerate(items):
        if not isinstance(item, dict):
            continue
        resource_type = _resource_type(item)
        name = _resource_name(item, index)
        tags = _tags(item)
        resources.append(
            CloudResource(
                id=f"r{index + 1}",
                provider=provider,
                service=_service(resource_type, provider),
                resource_type=resource_type,
                name=name,
                resource_id=_first_str(item, ["id", "resource_id", "arn", "self_link", "selfLink"]),
                region=_first_str(item, ["region", "location", "zone", "availability_zone"]),
                account=_first_str(item, ["account", "account_id", "subscription", "subscription_id", "project", "project_id"]) or account,
                environment=tags.get("environment") or tags.get("env") or environment,
                path=path,
                public=_is_public(item),
                encrypted=_encryption_state(item),
                logging_enabled=_logging_state(item),
                tags=tags,
                raw=item,
            )
        )
    return resources


def _extract_items(data: Any) -> list[tuple[Any, str]]:
    if isinstance(data, list):
        return [(item, f"$[{i}]") for i, item in enumerate(data)]
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("resources"), list):
        return [(item, f"$.resources[{i}]") for i, item in enumerate(data["resources"])]
    for key in ("inventory", "items", "assets", "aws", "azure", "gcp"):
        value = data.get(key)
        if isinstance(value, list):
            return [(item, f"$.{key}[{i}]") for i, item in enumerate(value)]
        if isinstance(value, dict) and isinstance(value.get("resources"), list):
            return [(item, f"$.{key}.resources[{i}]") for i, item in enumerate(value["resources"])]
    collected: list[tuple[Any, str]] = []
    for key, value in data.items():
        if isinstance(value, list) and all(isinstance(entry, dict) for entry in value):
            collected.extend((item, f"$.{key}[{i}]") for i, item in enumerate(value))
    if collected:
        return collected
    if any(key in data for key in ("type", "resource_type", "kind", "service")):
        return [(data, "$")]
    return []


def _resource_type(item: dict[str, Any]) -> str:
    return str(
        item.get("type")
        or item.get("resource_type")
        or item.get("kind")
        or item.get("resourceType")
        or item.get("service")
        or "unknown"
    )


def _resource_name(item: dict[str, Any], index: int) -> str:
    return str(
        item.get("name")
        or item.get("id")
        or item.get("resource_id")
        or item.get("displayName")
        or f"resource-{index + 1}"
    )


def _service(resource_type: str, provider: Provider) -> str:
    rt = resource_type.lower()
    if provider == "aws" and rt.startswith("aws_"):
        return rt.split("_")[1] if "_" in rt[4:] else rt[4:]
    if provider == "azure" and "/" in rt:
        return rt.split("/")[0].replace("microsoft.", "")
    if provider == "gcp" and "." in rt:
        return rt.split(".")[0]
    return rt


def _tags(item: dict[str, Any]) -> dict[str, str]:
    tags = item.get("tags") or item.get("labels") or {}
    if isinstance(tags, dict):
        return {str(k).lower(): str(v) for k, v in tags.items()}
    if isinstance(tags, list):
        flattened: dict[str, str] = {}
        for entry in tags:
            if isinstance(entry, dict) and "key" in entry:
                flattened[str(entry["key"]).lower()] = str(entry.get("value", ""))
        return flattened
    return {}


def _first_str(item: dict[str, Any], keys: list[str]) -> str | None:
    for key in keys:
        value = item.get(key)
        if value not in (None, ""):
            return str(value)
    return None


def _document_account(data: Any, provider: Provider) -> str | None:
    if isinstance(data, dict):
        keys = ["account", "account_id", "subscription", "subscription_id", "project", "project_id"]
        return _first_str(data, keys)
    return None


def _document_environment(data: Any) -> str | None:
    if isinstance(data, dict):
        return _first_str(data, ["environment", "env", "stage"])
    return None


def _is_public(item: dict[str, Any]) -> bool:
    blob = json.dumps(item, default=str).lower()
    if any(cidr in blob for cidr in PUBLIC_CIDRS):
        return True
    if "allusers" in blob or "allauthenticatedusers" in blob:
        return True
    for key in ("public", "public_access", "publicly_accessible", "is_public", "allow_blob_public_access"):
        if _bool_field(item, key) is True:
            return True
    network = str(item.get("public_network_access") or item.get("network_access") or "").lower()
    if network in {"enabled", "public", "all"}:
        return True
    scheme = str(item.get("scheme") or item.get("load_balancer_scheme") or "").lower()
    if scheme in {"internet-facing", "external"}:
        return True
    return False


def _bool_field(item: dict[str, Any], key: str) -> bool | None:
    if key not in item:
        return None
    value = item[key]
    if isinstance(value, bool):
        return value
    token = str(value).strip().lower()
    if token in TRUE_TOKENS:
        return True
    if token in FALSE_TOKENS:
        return False
    return None


def _encryption_state(item: dict[str, Any]) -> bool | None:
    for key in ("encrypted", "encryption", "encryption_enabled", "storage_encrypted", "server_side_encryption"):
        state = _bool_field(item, key)
        if state is not None:
            return state
        if key in item and isinstance(item[key], (dict, str)) and item[key]:
            return True
    for key in ("kms_key_id", "cmk", "customer_managed_key", "kms_key"):
        if item.get(key):
            return True
    return None


def _logging_state(item: dict[str, Any]) -> bool | None:
    for key in ("logging_enabled", "logging", "audit_logging", "access_logging", "diagnostic_settings", "flow_logs_enabled"):
        state = _bool_field(item, key)
        if state is not None:
            return state
        if key in item and item[key]:
            return True
    return None
