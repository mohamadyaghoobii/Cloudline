import type { Finding } from "../lib/api";

export function MetricCard({ label, value, detail }: { label: string; value: string | number; detail: string }) {
  return (
    <div className="metricCard">
      <span>{label}</span>
      <strong>{value}</strong>
      <p>{detail}</p>
    </div>
  );
}

export function FindingCard({ finding }: { finding: Finding }) {
  return (
    <article className={`finding ${finding.severity}`}>
      <div className="findingHeader">
        <div>
          <span className="pill">{finding.category}</span>
          <h3>{finding.title}</h3>
        </div>
        <strong>{finding.severity}</strong>
      </div>
      <p>{finding.description}</p>
      <dl>
        <div><dt>Resource</dt><dd>{finding.resource_type} / {finding.resource_name}</dd></div>
        <div><dt>Impact</dt><dd>{finding.impact}</dd></div>
        <div><dt>Fix</dt><dd>{finding.remediation}</dd></div>
      </dl>
      {finding.safer_example && <pre>{finding.safer_example}</pre>}
    </article>
  );
}
