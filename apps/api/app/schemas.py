from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Status = Literal["fail", "warn", "pass", "info"]
Provider = Literal["aws", "azure", "gcp", "generic"]
InputType = Literal["auto", "json", "yaml"]
ProviderHint = Literal["auto", "aws", "azure", "gcp", "generic"]

CATEGORIES = [
    "Network Exposure",
    "IAM & Permissions",
    "Storage Exposure",
    "Database Exposure",
    "Compute",
    "Encryption",
    "Logging & Monitoring",
    "Backup & Recovery",
    "Secrets",
    "Tags & Ownership",
    "Cost & Hygiene",
    "Maintainability",
]


class AnalyzeRequest(BaseModel):
    content: str = Field(..., min_length=1, description="Raw cloud inventory snapshot (JSON or YAML).")
    input_type: InputType = "auto"
    provider: ProviderHint = "auto"
    account_label: str | None = Field(default=None, description="Account, subscription, or project label for reporting.")
    environment: str | None = None
    strict_mode: bool = Field(default=False, description="Promote selected medium findings to a stricter posture.")
    enabled_categories: list[str] | None = Field(default=None, description="If set, only these rule categories are reported.")


class CloudResource(BaseModel):
    id: str
    provider: Provider
    service: str
    resource_type: str
    name: str
    resource_id: str | None = None
    region: str | None = None
    account: str | None = None
    environment: str | None = None
    path: str
    public: bool = False
    encrypted: bool | None = None
    logging_enabled: bool | None = None
    tags: dict[str, str] = Field(default_factory=dict)
    raw: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    rule_id: str
    title: str
    severity: Severity
    status: Status
    category: str
    provider: Provider
    account: str | None = None
    region: str | None = None
    resource_type: str
    resource_name: str
    resource_path: str | None = None
    affected_field: str | None = None
    description: str
    impact: str
    remediation: str
    safer_example: str | None = None
    confidence: float = 0.8
    references: list[str] = Field(default_factory=list)


class ScoreCard(BaseModel):
    score: int
    grade: str
    explanation: list[str]
    resources_analyzed: int
    exposed_resources: int
    checks_run: int
    checks_failed: int
    checks_passed: int


class AnalyzeResponse(BaseModel):
    schema_version: str = "1.0"
    score: int
    grade: str
    summary: str
    provider_detected: Provider
    account_label: str | None = None
    environment: str | None = None
    resources: list[CloudResource]
    exposed_resources: int
    findings: list[Finding]
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    score_card: ScoreCard
    recommended_next_steps: list[str]


class RuleInfo(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    providers: list[str]
    description: str


class ExampleFile(BaseModel):
    id: str
    name: str
    provider: str
    input_type: InputType
    description: str
    content: str


class AISummaryRequest(BaseModel):
    result: AnalyzeResponse
    audience: Literal["engineer", "executive"] = "engineer"


class AIRemediationRequest(BaseModel):
    finding: Finding
    format: Literal["notes", "ticket", "pull_request"] = "notes"


class AIResponse(BaseModel):
    provider: str
    enabled: bool
    content: str
    redactions: int = 0
