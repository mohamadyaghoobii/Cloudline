export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type ExampleFile = {
  id: string;
  name: string;
  provider: string;
  input_type: string;
  description: string;
  content: string;
};

export type Finding = {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  status: string;
  category: string;
  provider: string;
  account?: string | null;
  region?: string | null;
  resource_type: string;
  resource_name: string;
  resource_path?: string | null;
  affected_field?: string | null;
  description: string;
  impact: string;
  remediation: string;
  safer_example?: string | null;
  confidence: number;
  references: string[];
};

export type CloudResource = {
  id: string;
  provider: string;
  service: string;
  resource_type: string;
  name: string;
  region?: string | null;
  account?: string | null;
  environment?: string | null;
  public: boolean;
  encrypted?: boolean | null;
  logging_enabled?: boolean | null;
  tags: Record<string, string>;
};

export type ScoreCard = {
  score: number;
  grade: string;
  explanation: string[];
  resources_analyzed: number;
  exposed_resources: number;
  checks_run: number;
  checks_failed: number;
  checks_passed: number;
};

export type AnalysisResult = {
  schema_version: string;
  score: number;
  grade: string;
  summary: string;
  provider_detected: string;
  account_label?: string | null;
  environment?: string | null;
  resources: CloudResource[];
  exposed_resources: number;
  findings: Finding[];
  severity_counts: Record<Severity, number>;
  category_counts: Record<string, number>;
  score_card: ScoreCard;
  recommended_next_steps: string[];
};

export type RuleInfo = {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  providers: string[];
  description: string;
};

export type AIResponse = {
  provider: string;
  enabled: boolean;
  content: string;
  redactions: number;
};

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || `Request to ${path} failed (${response.status}).`);
  }
  return response.json();
}

export function getExamples(): Promise<ExampleFile[]> {
  return request<ExampleFile[]>("/api/examples");
}

export function getRules(): Promise<RuleInfo[]> {
  return request<RuleInfo[]>("/api/rules");
}

export function analyzeInventory(payload: {
  content: string;
  input_type: string;
  provider: string;
}): Promise<AnalysisResult> {
  return request<AnalysisResult>("/api/analyze", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function summarize(result: AnalysisResult, audience: string): Promise<AIResponse> {
  return request<AIResponse>("/api/ai/summarize", {
    method: "POST",
    body: JSON.stringify({ result, audience }),
  });
}

export function remediate(finding: Finding, format: string): Promise<AIResponse> {
  return request<AIResponse>("/api/ai/remediate", {
    method: "POST",
    body: JSON.stringify({ finding, format }),
  });
}
