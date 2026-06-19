"use client";

import type { AnalysisResult, Severity } from "../lib/api";
import { Findings } from "./Findings";
import { AiPanel } from "./AiPanel";
import { MeterBar, ProviderBadge, SEVERITY_ORDER, SeverityTag, Stat } from "./ui";

const EXPOSURE_CARDS: { key: string; label: string; categories: string[] }[] = [
  { key: "network", label: "Network exposure", categories: ["Network Exposure"] },
  { key: "iam", label: "IAM & permissions", categories: ["IAM & Permissions"] },
  { key: "storage", label: "Storage exposure", categories: ["Storage Exposure"] },
  { key: "database", label: "Database exposure", categories: ["Database Exposure"] },
  { key: "encryption", label: "Encryption", categories: ["Encryption"] },
  { key: "logging", label: "Logging & backups", categories: ["Logging & Monitoring", "Backup & Recovery"] },
];

function gradeClass(grade: string) {
  if (grade === "A") return "grade-a";
  if (grade === "B" || grade === "C") return "grade-b";
  return "grade-f";
}

export function AnalysisView({ result }: { result: AnalysisResult }) {
  const card = result.score_card;
  const categoryEntries = Object.entries(result.category_counts).sort((a, b) => b[1] - a[1]);
  const maxCategory = categoryEntries[0]?.[1] || 1;

  return (
    <>
      <section id="posture" className="panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">Posture</span>
            <h2>Cloud posture score</h2>
          </div>
          <ProviderBadge provider={result.provider_detected} />
        </div>

        <div className="score-row">
          <div className={`score-ring ${gradeClass(result.grade)}`}>
            <span className="score-num">{result.score}</span>
            <span className="score-grade">grade {result.grade}</span>
          </div>
          <div className="score-side">
            <p className="summary">{result.summary}</p>
            <MeterBar counts={result.severity_counts} />
            <div className="sev-legend">
              {SEVERITY_ORDER.map((key) => (
                <span key={key} className="sev-legend-item">
                  <SeverityTag severity={key as Severity} />
                  <b>{result.severity_counts[key as Severity] || 0}</b>
                </span>
              ))}
            </div>
          </div>
        </div>

        <div className="stat-grid">
          <Stat label="Resources" value={card.resources_analyzed} hint="normalized assets" />
          <Stat label="Exposed" value={card.exposed_resources} hint="internet-facing" />
          <Stat label="Findings" value={result.findings.length} hint="posture issues" />
          <Stat label="Checks passed" value={card.checks_passed} hint={`of ${card.checks_run}`} />
        </div>
      </section>

      <section id="exposure" className="panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">Exposure</span>
            <h2>Where risk clusters</h2>
          </div>
        </div>
        <div className="exposure-grid">
          {EXPOSURE_CARDS.map((cardDef) => {
            const items = result.findings.filter((f) => cardDef.categories.includes(f.category));
            const top = items.sort(
              (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
            )[0];
            return (
              <div key={cardDef.key} className={`exposure-card ${items.length ? "hot" : "ok"}`}>
                <span className="exposure-count">{items.length}</span>
                <strong>{cardDef.label}</strong>
                {top ? (
                  <span className="exposure-top">
                    <SeverityTag severity={top.severity} /> {top.title}
                  </span>
                ) : (
                  <span className="exposure-top muted">No issues detected</span>
                )}
              </div>
            );
          })}
        </div>

        {categoryEntries.length > 0 && (
          <div className="category-bars">
            {categoryEntries.map(([category, count]) => (
              <div key={category} className="category-bar">
                <span className="category-name">{category}</span>
                <span className="category-track">
                  <span className="category-fill" style={{ width: `${(count / maxCategory) * 100}%` }} />
                </span>
                <b>{count}</b>
              </div>
            ))}
          </div>
        )}
      </section>

      <section id="inventory" className="panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">Inventory</span>
            <h2>Analyzed resources</h2>
          </div>
          <span className="tag muted">{result.resources.length} resources</span>
        </div>
        <div className="table-wrap">
          <table className="inventory">
            <thead>
              <tr>
                <th>Resource</th>
                <th>Type</th>
                <th>Region</th>
                <th>Public</th>
                <th>Encrypted</th>
                <th>Owner</th>
              </tr>
            </thead>
            <tbody>
              {result.resources.map((resource) => (
                <tr key={resource.id}>
                  <td className="mono">{resource.name}</td>
                  <td className="muted">{resource.resource_type}</td>
                  <td>{resource.region || "—"}</td>
                  <td>{resource.public ? <span className="dot bad">public</span> : <span className="dot ok">private</span>}</td>
                  <td>
                    {resource.encrypted === false ? (
                      <span className="dot bad">no</span>
                    ) : resource.encrypted ? (
                      <span className="dot ok">yes</span>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td>{resource.tags.owner || resource.tags.team || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section id="findings" className="panel">
        <div className="panel-head">
          <div>
            <span className="eyebrow">Findings</span>
            <h2>Risk review</h2>
          </div>
        </div>
        <div className="next-steps">
          <h4>Recommended next steps</h4>
          <ol>
            {result.recommended_next_steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        </div>
        <Findings findings={result.findings} />
      </section>

      <AiPanel result={result} />
    </>
  );
}
