from typing import Any
import json
import yaml
from app.schemas import CloudResource


def parse_document(content: str) -> Any:
    text = content.strip()
    if not text:
        raise ValueError("Input is empty")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"Input is not valid JSON or YAML: {exc}") from exc


def detect_provider(data: Any, requested: str | None = None) -> str:
    if requested:
        return requested.lower()
    blob = json.dumps(data).lower()
    if any(token in blob for token in ["aws_", "security_group", "s3", "ec2", "rds", "iam"]):
        return "aws"
    if any(token in blob for token in ["microsoft.", "networksecuritygroups", "storageaccounts", "azure", "nsg"]):
        return "azure"
    if any(token in blob for token in ["compute.firewalls", "cloudsql", "gcp", "google", "iam.googleapis"]):
        return "gcp"
    if isinstance(data, dict) and str(data.get("provider", "")).lower() in {"aws", "azure", "gcp"}:
        return str(data.get("provider")).lower()
    return "generic"


def normalize_resources(data: Any, provider: str) -> list[CloudResource]:
    items = _extract_resource_items(data)
    resources: list[CloudResource] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        resource_type = str(item.get("type") or item.get("resource_type") or item.get("kind") or item.get("service") or "unknown")
        name = str(item.get("name") or item.get("id") or item.get("resource_id") or f"resource-{index + 1}")
        resource_id = item.get("id") or item.get("resource_id") or item.get("arn")
        region = item.get("region") or item.get("location") or item.get("zone")
        public = _is_public(item)
        encrypted = _encryption_state(item)
        resources.append(CloudResource(
            provider=provider,
            resource_type=resource_type,
            name=name,
            resource_id=str(resource_id) if resource_id is not None else None,
            region=str(region) if region is not None else None,
            path=f"resources[{index}]",
            public=public,
            encrypted=encrypted,
            raw=item,
        ))
    return resources


def _extract_resource_items(data: Any) -> list[Any]:
    if isinstance(data, list):
        return data
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("resources"), list):
        return data["resources"]
    for key in ["aws", "azure", "gcp", "inventory", "items", "assets"]:
        value = data.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, dict) and isinstance(value.get("resources"), list):
            return value["resources"]
    flattened: list[Any] = []
    for value in data.values():
        if isinstance(value, list):
            flattened.extend(value)
    return flattened


def _is_public(item: dict[str, Any]) -> bool:
    blob = json.dumps(item).lower()
    if "0.0.0.0/0" in blob or "::/0" in blob:
        return True
    if any(token in blob for token in ["publicly_accessible\": true", "public_access\": true", "\"public\": true"]):
        return True
    if item.get("public") is True or item.get("public_access") is True or item.get("publicly_accessible") is True:
        return True
    return False


def _encryption_state(item: dict[str, Any]) -> bool | None:
    keys = ["encrypted", "encryption", "server_side_encryption", "encryption_enabled", "kms_key_id", "cmk"]
    for key in keys:
        if key in item:
            value = item[key]
            if isinstance(value, bool):
                return value
            if value in (None, "", "none", "false", "False"):
                return False
            return True
    return None
