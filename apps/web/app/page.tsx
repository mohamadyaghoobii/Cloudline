"use client";

import { useEffect, useMemo, useState } from "react";
import { Shell } from "../components/Shell";
import { FindingCard, MetricCard } from "../components/Cards";
import { analyzeCloudInventory, getExamples, type AnalysisResult, type ExampleFile } from "../lib/api";

const fallback = `{
  "provider": "aws",
  "resources": [
    {
      "type": "aws_security_group_rule",
      "name": "ssh-from-anywhere",
      "from_port": 22,
      "to_port": 22,
      "cidr_blocks": ["0.0.0.0/0"],
      "tags": {}
    },
    {
      "type": "aws_s3_bucket",
      "name": "public-artifacts-demo",
      "public_access": true,
      "encrypted": false,
      "tags": {}
    }
  ]
}`;

export default function Home() {
  const [examples, setExamples] = useState<ExampleFile[]>([]);
  const [content, setContent] = useState(fallback);
  const [inputType, setInputType] = useState("auto");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    getExamples().then((items) => {
      setExamples(items);
      if (items[0]) {
        setContent(items[0].content);
        setInputType(items[0].input_type);
      }
    }).catch((err) => setError(err.message));
  }, []);

  const topCategories = useMemo(() => {
    if (!result) return [];
    return Object.entries(result.category_counts).sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [result]);

  async function runAnalysis() {
    setLoading(true);
    setError(null);
    try {
      setResult(await analyzeCloudInventory(content, inputType));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed");
    } finally {
      setLoading(false);
    }
  }

  function loadExample(example: ExampleFile) {
    setContent(example.content);
    setInputType(example.input_type);
    setResult(null);
    setError(null);
  }

  return (
    <Shell>
      <header className="hero">
        <div>
          <span className="eyebrow">Cloud posture module</span>
          <h1>Review cloud exposure before it becomes production drift.</h1>
          <p>Paste an exported AWS, Azure, or GCP inventory snapshot. Cloudline highlights public exposure, broad IAM, missing encryption, weak logging, and hygiene gaps.</p>
        </div>
        <button onClick={runAnalysis} disabled={loading}>{loading ? "Reviewing..." : "Run review"}</button>
      </header>

      <section className="grid two">
        <div className="panel editorPanel">
          <div className="panelHeader">
            <div>
              <span className="eyebrow">Inventory input</span>
              <h2>Cloud inventory</h2>
            </div>
            <select value={inputType} onChange={(event) => setInputType(event.target.value)}>
              <option value="auto">Auto detect</option>
              <option value="aws_inventory">AWS</option>
              <option value="azure_inventory">Azure</option>
              <option value="gcp_inventory">GCP</option>
              <option value="generic_json_yaml">Generic JSON/YAML</option>
            </select>
          </div>
          <textarea value={content} onChange={(event) => setContent(event.target.value)} spellCheck={false} />
          <div className="examples">
            {examples.map((example) => <button key={example.id} onClick={() => loadExample(example)}>{example.name}</button>)}
          </div>
          {error && <p className="error">{error}</p>}
        </div>

        <div className="panel">
          <span className="eyebrow">Posture summary</span>
          {result ? (
            <>
              <div className="scoreRow">
                <div className="score">{result.score}</div>
                <div>
                  <strong>Grade {result.grade}</strong>
                  <p>{result.summary}</p>
                </div>
              </div>
              <div className="miniGrid">
                <MetricCard label="Provider" value={result.provider_detected.toUpperCase()} detail="Detected from inventory" />
                <MetricCard label="Resources" value={result.resources.length} detail="Normalized assets" />
                <MetricCard label="Findings" value={result.findings.length} detail="Posture issues" />
              </div>
              <div className="breakdown">
                {Object.entries(result.severity_counts).map(([key, value]) => <span key={key}>{key}: {value}</span>)}
              </div>
              <h3>Next steps</h3>
              <ul>{result.recommended_next_steps.map((step) => <li key={step}>{step}</li>)}</ul>
            </>
          ) : (
            <div className="emptyState">
              <strong>No analysis yet</strong>
              <p>Load a sample or paste your own cloud inventory, then run the review.</p>
            </div>
          )}
        </div>
      </section>

      {result && (
        <section className="grid two lower">
          <div className="panel">
            <span className="eyebrow">Findings</span>
            <h2>Risk review</h2>
            <div className="findings">{result.findings.map((finding, index) => <FindingCard key={`${finding.id}-${index}`} finding={finding} />)}</div>
          </div>
          <div className="panel">
            <span className="eyebrow">Categories</span>
            <h2>Where risk clusters</h2>
            <div className="categoryList">
              {topCategories.map(([category, count]) => <div key={category}><span>{category}</span><strong>{count}</strong></div>)}
            </div>
            <h3>Score explanation</h3>
            <ul>{result.score_explanation.map((line) => <li key={line}>{line}</li>)}</ul>
          </div>
        </section>
      )}
    </Shell>
  );
}
