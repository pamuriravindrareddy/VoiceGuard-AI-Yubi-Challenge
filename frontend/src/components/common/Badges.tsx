import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  HelpCircle,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  DetectionSource,
  InvariantStatus,
  RecommendedAction,
  RiskLevel,
  Severity,
} from "../../types/api";
import {
  INVARIANT_STATUS_STYLES,
  RECOMMENDED_ACTION_STYLES,
  RISK_LEVEL_STYLES,
  SEVERITY_STYLES,
  formatLabel,
} from "../../utils/format";

export function SeverityBadge({ severity }: { severity: Severity }) {
  const style = SEVERITY_STYLES[severity];
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${style.badge}`}
    >
      {formatLabel(severity)}
    </span>
  );
}

export function RiskLevelBadge({ level }: { level: RiskLevel }) {
  const style = RISK_LEVEL_STYLES[level] ?? RISK_LEVEL_STYLES.medium;
  return (
    <span
      className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${style.badge}`}
    >
      {formatLabel(level)}
    </span>
  );
}

export function InvariantStatusBadge({ status }: { status: InvariantStatus }) {
  const style = INVARIANT_STATUS_STYLES[status] ?? INVARIANT_STATUS_STYLES.indeterminate;
  const Icon =
    status === "satisfied" || status === "passed"
      ? CheckCircle2
      : status === "violated"
      ? ShieldAlert
      : status === "indeterminate"
      ? HelpCircle
      : MinusCircle;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${style.badge}`}
    >
      <Icon className="w-3.5 h-3.5" />
      {style.label}
    </span>
  );
}

export function RecommendedActionBadge({ action }: { action: RecommendedAction }) {
  const cls = RECOMMENDED_ACTION_STYLES[action] ?? RECOMMENDED_ACTION_STYLES.flag_for_review;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${cls}`}>
      {formatLabel(action)}
    </span>
  );
}

export function SourceBadge({ source }: { source: DetectionSource }) {
  if (source === "ai_advisory") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold border bg-violet-50 text-violet-800 border-violet-200">
        <Bot className="w-3.5 h-3.5" />
        AI Advisory (Unverified)
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium border bg-slate-100 text-slate-700 border-slate-200">
      <ShieldCheck className="w-3.5 h-3.5 text-slate-500" />
      {formatLabel(source)}
    </span>
  );
}

export function ManualReviewBadge() {
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold border bg-amber-50 text-amber-800 border-amber-300">
      <AlertTriangle className="w-3.5 h-3.5" />
      Human Review Required
    </span>
  );
}
