import type {
  InvariantStatus,
  RecommendedAction,
  RiskLevel,
  Severity,
} from "../types/api";

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) {
    return "N/A";
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatLabel(raw: string | null | undefined): string {
  if (!raw) {
    return "Unknown";
  }
  return raw
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function formatPercent(confidence: number): string {
  return `${Math.round(confidence * 100)}%`;
}

export const SEVERITY_STYLES: Record<Severity, { badge: string; bar: string; text: string }> = {
  low: {
    badge: "bg-emerald-50 text-emerald-800 border-emerald-200",
    bar: "bg-emerald-500",
    text: "text-emerald-700",
  },
  medium: {
    badge: "bg-amber-50 text-amber-800 border-amber-200",
    bar: "bg-amber-500",
    text: "text-amber-700",
  },
  high: {
    badge: "bg-orange-50 text-orange-800 border-orange-200",
    bar: "bg-orange-500",
    text: "text-orange-700",
  },
  critical: {
    badge: "bg-red-50 text-red-800 border-red-200",
    bar: "bg-red-600",
    text: "text-red-700",
  },
};

export const RISK_LEVEL_STYLES: Record<RiskLevel, { badge: string; color: string }> = {
  safe: {
    badge: "bg-slate-100 text-slate-700 border-slate-300",
    color: "#64748b",
  },
  low: {
    badge: "bg-emerald-50 text-emerald-800 border-emerald-200",
    color: "#10b981",
  },
  medium: {
    badge: "bg-amber-50 text-amber-800 border-amber-200",
    color: "#f59e0b",
  },
  high: {
    badge: "bg-orange-50 text-orange-800 border-orange-200",
    color: "#f97316",
  },
  critical: {
    badge: "bg-red-50 text-red-800 border-red-200",
    color: "#dc2626",
  },
};

export const INVARIANT_STATUS_STYLES: Record<
  InvariantStatus,
  { badge: string; label: string; border: string }
> = {
  satisfied: {
    badge: "bg-emerald-50 text-emerald-800 border-emerald-200",
    label: "Satisfied",
    border: "border-l-emerald-500",
  },
  passed: {
    badge: "bg-emerald-50 text-emerald-800 border-emerald-200",
    label: "Satisfied",
    border: "border-l-emerald-500",
  },
  violated: {
    badge: "bg-red-50 text-red-800 border-red-200",
    label: "Violated",
    border: "border-l-red-600",
  },
  indeterminate: {
    badge: "bg-amber-50 text-amber-900 border-amber-300",
    label: "Indeterminate",
    border: "border-l-amber-500",
  },
  not_applicable: {
    badge: "bg-slate-100 text-slate-600 border-slate-200",
    label: "Not Applicable",
    border: "border-l-slate-300",
  },
  skipped: {
    badge: "bg-slate-100 text-slate-600 border-slate-200",
    label: "Not Applicable",
    border: "border-l-slate-300",
  },
};

export const RECOMMENDED_ACTION_STYLES: Record<RecommendedAction, string> = {
  allow: "bg-emerald-50 text-emerald-800 border-emerald-200",
  log_and_monitor: "bg-sky-50 text-sky-800 border-sky-200",
  flag_for_review: "bg-amber-50 text-amber-800 border-amber-200",
  escalate: "bg-orange-50 text-orange-800 border-orange-200",
  block_and_remediate: "bg-red-50 text-red-800 border-red-200",
};
