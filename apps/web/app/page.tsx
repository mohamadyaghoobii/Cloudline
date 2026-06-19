"use client";

import { useEffect, useRef, useState } from "react";
import { Sidebar } from "../components/Sidebar";
import { AnalysisView } from "../components/AnalysisView";
import { analyzeInventory, getExamples, type AnalysisResult, type ExampleFile } from "../lib/api";

const STARTER = `{
  "provider": "aws",
  "resources": [
    {
      "type": "aws_security_group_rule",
      "name": "ssh-from-anywhere",
      "from_port": 22,
      "to_port": 22,
      "cidr_blocks": ["0.0.0.0/0"],
      "tags": {}
    }
  ]
}`;

export default function Home() {
  const [examples, setExamples] = useState<ExampleFile[]>([]);
  const [content, setContent] = useState(STARTER);
  const [inputType, setInputType] = useState("auto");
  const [provider, setProvider] = useState("auto");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const dropRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    getExamples()
      .then(setExamples)
      .catch((err) => setError(err.message));
  }, []);

  async function run() {
    setLoading(true);
    setError(null);
    try {
      setResult(await analyzeInventory({ content, input_type: inputType, provider }));
      document.getElementById("posture")?.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "Analysis failed");
    } finally {
      setLoading(false);
    }
  }

  function loadExample(example: ExampleFile) {
    setContent(example.content);
    setInputType(example.input_type);
    setProvider("auto");
    setResult(null);
    setError(null);
  }

  async function onDrop(event: React.DragEvent) {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files[0];
    if (file) {
      setContent(await file.text());
      setInputType(file.name.endsWith(".yaml") || file.name.endsWith(".yml") ? "yaml" : "auto");
      setResult(null);
    }
  }

  return (
    <div className="shell">
      <Sidebar active="analyze" />
      <main className="content">
        <header className="topbar">
          <div>
            <span className="eyebrow">Cloud posture module</span>
            <h1>Review cloud exposure before it becomes an incident.</h1>
            <p className="lede">
              Paste an exported AWS, Azure, or GCP inventory snapshot. Cloudline flags public exposure,
              risky IAM, public storage and databases, weak encryption, and missing operational guardrails —
              with severity, remediation, and a transparent score.
            </p>
          </div>
        </header>

        <section id="analyze" className="grid">
          <div className="panel editor-panel">
            <div className="panel-head">
              <div>
                <span className="eyebrow">Inventory input</span>
                <h2>Cloud inventory snapshot</h2>
              </div>
              <div className="selectors">
                <label>
                  Provider
                  <select value={provider} onChange={(e) => setProvider(e.target.value)}>
                    <option value="auto">Auto detect</option>
                    <option value="aws">AWS</option>
                    <option value="azure">Azure</option>
                    <option value="gcp">GCP</option>
                    <option value="generic">Generic</option>
                  </select>
                </label>
                <label>
                  Format
                  <select value={inputType} onChange={(e) => setInputType(e.target.value)}>
                    <option value="auto">Auto</option>
                    <option value="json">JSON</option>
                    <option value="yaml">YAML</option>
                  </select>
                </label>
              </div>
            </div>

            <div
              ref={dropRef}
              className={`drop ${dragging ? "active" : ""}`}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={onDrop}
            >
              <textarea
                value={content}
                onChange={(e) => setContent(e.target.value)}
                spellCheck={false}
                aria-label="Cloud inventory snapshot"
              />
              <span className="drop-hint">Drop a .json or .yaml file, or paste above</span>
            </div>

            <div className="actions">
              <button onClick={run} disabled={loading || !content.trim()}>
                {loading ? "Reviewing…" : "Run review"}
              </button>
              <button className="ghost" onClick={() => { setContent(""); setResult(null); setError(null); }}>
                Clear
              </button>
            </div>

            <div className="examples">
              <span className="examples-label">Sample inventories</span>
              <div className="example-chips">
                {examples.map((example) => (
                  <button key={example.id} className="chip" onClick={() => loadExample(example)} title={example.description}>
                    <span className={`provider provider-${example.provider}`}>{example.provider}</span>
                    {example.name}
                  </button>
                ))}
              </div>
            </div>

            {error && <p className="error" role="alert">{error}</p>}
          </div>

          <div className="panel side-panel">
            <span className="eyebrow">Status</span>
            {loading ? (
              <div className="loading">
                <div className="spinner" aria-hidden />
                <strong>Reviewing inventory…</strong>
                <p className="muted">Parsing resources and running posture checks.</p>
              </div>
            ) : result ? (
              <div className="quick">
                <div className={`quick-score grade-${result.grade.toLowerCase()}`}>{result.score}</div>
                <div>
                  <strong>Grade {result.grade}</strong>
                  <p className="muted small">{result.summary}</p>
                </div>
                <a className="jump" href="#findings">View {result.findings.length} findings →</a>
              </div>
            ) : (
              <div className="empty">
                <strong>No analysis yet</strong>
                <p>Load a sample or paste your own inventory, then run the review to see the score, exposure map, and findings.</p>
              </div>
            )}
          </div>
        </section>

        {result && <AnalysisView result={result} />}

        <footer className="footer">
          <span>Cloudline · lightweight cloud posture review</span>
          <span className="muted">Analyzes snapshots only — no cloud credentials required.</span>
        </footer>
      </main>
    </div>
  );
}
