export type ExampleFile = {
  id: string;
  name: string;
  input_type: string;
  provider: string;
  description: string;
  content: string;
};

export type Finding = {
  id: string;
  title: string;
  severity: string;
  status: string;
  category: string;
  provider: string;
  resource_type: string;
  resource_name: string;
  affected_field?: string | null;
  description: string;
  impact: string;
  remediation: string;
  safer_example?: string | null;
  confidence: number;
};

export type AnalysisResult = {
  score: number;
  grade: string;
  summary: string;
  provider_detected: string;
  resources: Array<{ provider: string; resource_type: string; name: string; public: boolean; encrypted?: boolean | null }>;
  findings: Finding[];
  category_counts: Record<string, number>;
  severity_counts: Record<string, number>;
  recommended_next_steps: string[];
  score_explanation: string[];
};

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

export async function getExamples(): Promise<ExampleFile[]> {
  const response = await fetch(`${API_BASE}/api/examples`, { cache: "no-store" });
  if (!response.ok) throw new Error("Failed to load examples");
  return response.json();
}

export async function analyzeCloudInventory(content: string, inputType: string): Promise<AnalysisResult> {
  const response = await fetch(`${API_BASE}/api/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content, input_type: inputType })
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || "Analysis failed");
  }
  return response.json();
}
