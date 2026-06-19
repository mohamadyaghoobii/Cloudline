"use client";

import { useState } from "react";
import type { AIResponse, AnalysisResult } from "../lib/api";
import { summarize } from "../lib/api";
import { CopyButton } from "./ui";

export function AiPanel({ result }: { result: AnalysisResult }) {
  const [audience, setAudience] = useState("engineer");
  const [output, setOutput] = useState<AIResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      setOutput(await summarize(result, audience));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Summary failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section id="assistant" className="panel">
      <div className="panel-head">
        <div>
          <span className="eyebrow">Assistant</span>
          <h2>Posture narrative</h2>
        </div>
        <div className="seg">
          {["engineer", "executive"].map((value) => (
            <button
              key={value}
              className={audience === value ? "seg-on" : ""}
              onClick={() => setAudience(value)}
            >
              {value}
            </button>
          ))}
        </div>
      </div>
      <p className="muted small">
        Runs locally and key-free by default. Wiring a provider via <code>AI_PROVIDER</code> is optional;
        sensitive identifiers are redacted before any external call.
      </p>
      <div className="row">
        <button onClick={run} disabled={busy}>{busy ? "Writing…" : "Generate summary"}</button>
        {output && <CopyButton text={output.content} label="Copy" />}
        {output && (
          <span className="tag muted">
            {output.enabled ? `provider: ${output.provider}` : "local mode"}
            {output.redactions > 0 ? ` · ${output.redactions} redacted` : ""}
          </span>
        )}
      </div>
      {error && <p className="error">{error}</p>}
      {output && <pre className="narrative">{output.content}</pre>}
    </section>
  );
}
