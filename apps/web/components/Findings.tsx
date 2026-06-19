"use client";

import { useState } from "react";
import type { AIResponse, Finding } from "../lib/api";
import { remediate } from "../lib/api";
import { CopyButton, SeverityTag, SEVERITY_ORDER } from "./ui";

function FindingCard({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState<AIResponse | null>(null);
  const [busy, setBusy] = useState(false);

  async function generateTicket() {
    setBusy(true);
    try {
      setDraft(await remediate(finding, "ticket"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <article className={`finding sev-border-${finding.severity}`}>
      <button className="finding-head" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <div className="finding-head-main">
          <SeverityTag severity={finding.severity} />
          <span className="finding-title">{finding.title}</span>
        </div>
        <div className="finding-head-meta">
          <span className="tag muted">{finding.category}</span>
          <span className="chevron" aria-hidden>{open ? "−" : "+"}</span>
        </div>
      </button>
      <p className="finding-desc">{finding.description}</p>
      <div className="finding-tags">
        <span className="kv"><b>Resource</b> {finding.resource_type} / {finding.resource_name}</span>
        {finding.region && <span className="kv"><b>Region</b> {finding.region}</span>}
        {finding.affected_field && <span className="kv"><b>Field</b> {finding.affected_field}</span>}
        <span className="kv"><b>Confidence</b> {(finding.confidence * 100).toFixed(0)}%</span>
      </div>
      {open && (
        <div className="finding-body">
          <div className="finding-block">
            <h4>Impact</h4>
            <p>{finding.impact}</p>
          </div>
          <div className="finding-block">
            <div className="block-head">
              <h4>Remediation</h4>
              <CopyButton text={finding.remediation} />
            </div>
            <p>{finding.remediation}</p>
          </div>
          {finding.safer_example && (
            <div className="finding-block">
              <div className="block-head">
                <h4>Safer configuration</h4>
                <CopyButton text={finding.safer_example} />
              </div>
              <pre>{finding.safer_example}</pre>
            </div>
          )}
          <div className="finding-actions">
            <button className="ghost sm" onClick={generateTicket} disabled={busy}>
              {busy ? "Generating…" : "Generate ticket"}
            </button>
            {draft && <CopyButton text={draft.content} label="Copy ticket" />}
          </div>
          {draft && <pre className="ticket">{draft.content}</pre>}
        </div>
      )}
    </article>
  );
}

export function Findings({ findings }: { findings: Finding[] }) {
  const grouped = SEVERITY_ORDER.map((severity) => ({
    severity,
    items: findings.filter((f) => f.severity === severity),
  })).filter((group) => group.items.length > 0);

  if (findings.length === 0) {
    return (
      <div className="empty good">
        <strong>No posture findings</strong>
        <p>This inventory passed every applicable check. Keep comparing snapshots to catch drift early.</p>
      </div>
    );
  }

  return (
    <div className="findings">
      {grouped.map((group) => (
        <div key={group.severity} className="finding-group">
          <div className="finding-group-head">
            <SeverityTag severity={group.severity} />
            <span>{group.items.length} {group.items.length === 1 ? "finding" : "findings"}</span>
          </div>
          {group.items.map((finding) => (
            <FindingCard key={finding.id} finding={finding} />
          ))}
        </div>
      ))}
    </div>
  );
}
