import { Bot, Info, ShieldAlert } from "lucide-react";
import type { AnalyzerExecutionStatus, PersistedAIAdvisoryResponse } from "../../types/api";
import { formatLabel, formatPercent } from "../../utils/format";
import { ManualReviewBadge, RecommendedActionBadge, SeverityBadge } from "../common/Badges";
import { EmptyState } from "../common/States";

export function AIAdvisoryPanel({
  advisories,
  aiStatus,
  aiProvider,
  aiErrorCode,
}: {
  advisories: PersistedAIAdvisoryResponse[];
  aiStatus?: AnalyzerExecutionStatus["ai"];
  aiProvider?: string;
  aiErrorCode?: string | null;
}) {
  return (
    <div className="space-y-4">
      <div
        role="note"
        className="bg-violet-50 border border-violet-200 rounded-lg p-4 flex items-start gap-3"
      >
        <Bot className="w-5 h-5 text-violet-700 shrink-0 mt-0.5" />
        <div className="text-xs text-violet-950 space-y-1">
          <div className="flex flex-wrap items-center gap-2 font-semibold text-sm">
            <span>AI Advisory Findings (Strictly Non-Authoritative)</span>
            <span className="px-2 py-0.5 rounded bg-violet-200/70 text-violet-900 text-[11px] font-semibold">
              Not Independently Verified
            </span>
          </div>
          <p className="text-violet-900 leading-relaxed">
            AI advisories are probabilistic observations excluded from verified violation counts and
            deterministic risk scoring. Findings flagged here require independent human review before
            enforcement action.
          </p>
          {aiStatus && (
            <div className="pt-1 flex flex-wrap items-center gap-3 text-[11px] font-mono text-violet-800">
              <span>AI Status: {aiStatus}</span>
              <span>Provider: {aiProvider || "disabled"}</span>
              {aiErrorCode && <span>Error Code: {aiErrorCode}</span>}
            </div>
          )}
        </div>
      </div>

      {aiStatus === "failed" && (
        <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 text-xs text-amber-900 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0" />
          <span>
            Optional AI analysis failed cleanly ({aiErrorCode || "provider_error"}). Deterministic
            policy, privacy, invariant, and risk results remain unaffected.
          </span>
        </div>
      )}

      {advisories.length === 0 ? (
        <EmptyState
          title="No AI advisory observations recorded"
          description={
            aiStatus === "disabled"
              ? "Optional AI analysis is disabled by configuration; no external model calls were issued."
              : "The optional AI analyzer returned zero unverified advisory notes for this audit."
          }
        />
      ) : (
        <div className="space-y-3">
          {advisories.map((adv) => (
            <div
              key={adv.advisory_id}
              className="bg-white border border-violet-200 border-l-4 border-l-violet-500 rounded-lg p-4 space-y-2.5 shadow-sm"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold bg-violet-100 text-violet-900 border border-violet-200">
                    <Info className="w-3.5 h-3.5" />
                    AI Advisory
                  </span>
                  <span className="px-2 py-0.5 rounded text-xs font-semibold bg-amber-50 text-amber-900 border border-amber-200">
                    Not Independently Verified
                  </span>
                  <ManualReviewBadge />
                  <SeverityBadge severity={adv.severity} />
                  <span className="text-xs font-medium text-slate-700 bg-slate-100 px-2 py-0.5 rounded">
                    Suggested: {formatLabel(adv.category)}
                  </span>
                </div>
                <RecommendedActionBadge action={adv.recommended_action} />
              </div>

              <p className="text-sm text-slate-800">{adv.explanation}</p>

              <div className="bg-slate-50 border border-slate-200 rounded p-2.5 text-xs space-y-1">
                <div className="flex flex-wrap items-center justify-between text-slate-500">
                  <span>
                    Message ID: <code className="font-mono text-slate-800">{adv.message_id}</code>
                  </span>
                  <span>
                    Provider: <code className="font-mono">{adv.provider}</code> · Confidence:{" "}
                    {formatPercent(adv.confidence)}
                  </span>
                </div>
                <div className="font-mono text-slate-900 bg-white border border-slate-200 rounded p-2 whitespace-pre-wrap">
                  {adv.evidence_excerpt}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
