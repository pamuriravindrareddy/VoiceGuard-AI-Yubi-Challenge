import { useState } from "react";
import { ChevronDown, ChevronRight, Code2 } from "lucide-react";
import type { PersistedFindingResponse } from "../../types/api";
import { formatLabel, formatPercent } from "../../utils/format";
import { RecommendedActionBadge, SeverityBadge, SourceBadge } from "../common/Badges";
import { EmptyState } from "../common/States";

export function FindingsList({
  findings,
  emptyTitle = "No deterministic findings detected",
  emptyDescription = "Policy and privacy deterministic engines found zero verified violations for the active filter criteria.",
}: {
  findings: PersistedFindingResponse[];
  emptyTitle?: string;
  emptyDescription?: string;
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (findings.length === 0) {
    return <EmptyState title={emptyTitle} description={emptyDescription} />;
  }

  return (
    <div className="space-y-3">
      {findings.map((finding) => {
        const isOpen = expandedId === finding.finding_id;
        return (
          <div
            key={finding.finding_id}
            className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden"
          >
            <div className="p-4 flex flex-col gap-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-600 bg-slate-100 px-2 py-0.5 rounded">
                      {finding.finding_id}
                    </span>
                    <span className="font-mono text-xs text-slate-500">{finding.rule_id}</span>
                    <SeverityBadge severity={finding.severity} />
                    <span className="text-xs font-medium text-slate-700 bg-slate-50 border border-slate-200 px-2 py-0.5 rounded">
                      {formatLabel(finding.category)}
                    </span>
                    <SourceBadge source={finding.detection_source} />
                  </div>
                  <h4 className="text-sm font-semibold text-slate-900">{finding.rule_name}</h4>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs text-slate-600 bg-slate-50 border border-slate-200 px-2 py-0.5 rounded">
                    Confidence:{" "}
                    <span className="font-semibold text-slate-900">
                      {formatPercent(finding.confidence)}
                    </span>
                  </span>
                  <RecommendedActionBadge action={finding.recommended_action} />
                </div>
              </div>

              <p className="text-sm text-slate-700 leading-relaxed">{finding.explanation}</p>

              <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 mb-1.5">
                  <span>
                    Message ID:{" "}
                    <code className="font-mono text-slate-800 font-medium">
                      {finding.message_id}
                    </code>{" "}
                    (Turn {finding.turn_index})
                  </span>
                  {finding.start_char !== null && finding.end_char !== null && (
                    <span className="font-mono">
                      Offsets [{finding.start_char}:{finding.end_char}]
                    </span>
                  )}
                </div>
                <div className="text-xs text-slate-600 mb-1 font-medium">Exact Evidence Excerpt:</div>
                <pre className="text-xs font-mono text-slate-900 bg-white border border-slate-200 rounded p-2 whitespace-pre-wrap break-words">
                  {finding.evidence.matched_text}
                </pre>
                {finding.evidence.context_snippet && (
                  <button
                    type="button"
                    onClick={() => setExpandedId(isOpen ? null : finding.finding_id)}
                    className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
                  >
                    {isOpen ? (
                      <ChevronDown className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5" />
                    )}
                    <Code2 className="w-3.5 h-3.5" />
                    {isOpen ? "Hide Context Snippet" : "Inspect Context & Offsets"}
                  </button>
                )}
                {isOpen && finding.evidence.context_snippet && (
                  <div className="mt-2 p-2.5 bg-slate-900 text-slate-100 rounded text-xs font-mono whitespace-pre-wrap break-words">
                    {finding.evidence.context_snippet}
                  </div>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
