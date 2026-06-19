from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from app.schemas import ExampleFile

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "examples"

MANIFEST: list[dict[str, str]] = [
    {"id": "aws-risky", "name": "Risky AWS inventory", "provider": "aws", "input_type": "json",
     "file": "aws-risky-inventory.json",
     "description": "Public SG, public S3, public RDS, wildcard IAM, IMDSv1, and disabled CloudTrail."},
    {"id": "aws-hardened", "name": "Hardened AWS inventory", "provider": "aws", "input_type": "json",
     "file": "aws-hardened-inventory.json",
     "description": "Private networking, encryption, backups, logging, and ownership tags."},
    {"id": "aws-public-s3", "name": "AWS public S3 bucket", "provider": "aws", "input_type": "json",
     "file": "aws-public-s3.json",
     "description": "A single public, unencrypted S3 bucket with no versioning or logging."},
    {"id": "aws-open-sg", "name": "AWS open security group", "provider": "aws", "input_type": "json",
     "file": "aws-open-security-group.json",
     "description": "Security group exposing RDP (3389) to the public internet."},
    {"id": "aws-public-rds", "name": "AWS public RDS", "provider": "aws", "input_type": "json",
     "file": "aws-public-rds.json",
     "description": "Publicly accessible RDS with no encryption, backups, or deletion protection."},
    {"id": "azure-risky", "name": "Risky Azure inventory", "provider": "azure", "input_type": "json",
     "file": "azure-risky-inventory.json",
     "description": "NSG exposure, public storage, broad Owner role, public Key Vault and SQL."},
    {"id": "azure-hardened", "name": "Hardened Azure inventory", "provider": "azure", "input_type": "json",
     "file": "azure-hardened-inventory.json",
     "description": "Private networking, encryption, soft delete, and diagnostics enabled."},
    {"id": "gcp-risky", "name": "Risky GCP inventory", "provider": "gcp", "input_type": "json",
     "file": "gcp-risky-inventory.json",
     "description": "Public firewall, public GCS, public Cloud SQL, primitive Owner role, external IP."},
    {"id": "gcp-hardened", "name": "Hardened GCP inventory", "provider": "gcp", "input_type": "json",
     "file": "gcp-hardened-inventory.json",
     "description": "Private VPC, uniform bucket access, private Cloud SQL with backups."},
    {"id": "generic-risky", "name": "Generic cloud inventory (YAML)", "provider": "generic", "input_type": "yaml",
     "file": "generic-cloud-risky.yaml",
     "description": "Provider-agnostic snapshot with public storage, open ports, and an embedded secret."},
]


@lru_cache
def load_examples() -> list[ExampleFile]:
    examples: list[ExampleFile] = []
    for entry in MANIFEST:
        content = (EXAMPLES_DIR / entry["file"]).read_text(encoding="utf-8")
        examples.append(
            ExampleFile(
                id=entry["id"],
                name=entry["name"],
                provider=entry["provider"],
                input_type=entry["input_type"],  # type: ignore[arg-type]
                description=entry["description"],
                content=content,
            )
        )
    return examples
