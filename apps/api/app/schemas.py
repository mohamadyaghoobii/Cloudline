from typing import Any, Literal
from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Status = Literal["fail", "warn", "pass", "info"]
InputType = Literal["auto", "aws_inventory", "azure_inventory", "gcp_inventory", "generic_json_yaml"]


class AnalyzeRequest(BaseModel):
    content: str = Field(..., min_length=1)
    input_type: InputType = "auto"
    project_name: str | None = None
    cloud_provider: str | None = None
    environment: str | None = None
    strict_mode: bool = False
    enabled_rule_categories: list[str] | None = None


class CloudResource(BaseModel):
    provider: str
    resource_type: str
    name: str
    resource_id: str | None = None
    region: str | None = None
    path: str | None = None
    public: bool = False
    encrypted: bool | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    status: Status
    category: str
    provider: str
    resource_type: str
    resource_name: str
    affected_field: str | None = None
    description: str
    impact: str
    remediation: str
    safer_example: str | None = None
    confidence: float = 0.8
    references: list[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    score: int
    grade: str
    summary: str
    provider_detected: str
    resources: list[CloudResource]
    findings: list[Finding]
    category_counts: dict[str, int]
    severity_counts: dict[str, int]
    recommended_next_steps: list[str]
    score_explanation: list[str]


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
    input_type: InputType
    provider: str
    description: str
    content: str
