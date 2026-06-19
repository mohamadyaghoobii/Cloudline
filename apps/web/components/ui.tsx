"use client";

import { useState } from "react";
import type { Severity } from "../lib/api";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function SeverityTag({ severity }: { severity: Severity }) {
  return <span className={`tag sev-${severity}`}>{severity}</span>;
}

export function Stat({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <div className="stat">
      <span className="stat-label">{label}</span>
      <strong className="stat-value">{value}</strong>
      {hint && <span className="stat-hint">{hint}</span>}
    </div>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }
  return (
    <button type="button" className="ghost sm" onClick={copy}>
      {copied ? "Copied" : label}
    </button>
  );
}

export function MeterBar({ counts }: { counts: Record<Severity, number> }) {
  const total = SEVERITY_ORDER.reduce((sum, key) => sum + (counts[key] || 0), 0);
  if (total === 0) return <div className="meter empty" />;
  return (
    <div className="meter" role="img" aria-label="Severity distribution">
      {SEVERITY_ORDER.map((key) => {
        const value = counts[key] || 0;
        if (value === 0) return null;
        return (
          <span
            key={key}
            className={`meter-seg sev-bg-${key}`}
            style={{ width: `${(value / total) * 100}%` }}
            title={`${key}: ${value}`}
          />
        );
      })}
    </div>
  );
}

export function ProviderBadge({ provider }: { provider: string }) {
  return <span className={`provider provider-${provider}`}>{provider.toUpperCase()}</span>;
}
