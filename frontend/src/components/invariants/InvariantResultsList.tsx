import { AlertTriangle, FileCheck2 } from "lucide-react";
import type { PersistedInvariantResultResponse } from "../../types/api";
import { INVARIANT_STATUS_STYLES, formatLabel, formatPercent } from "../../utils/format";
import { InvariantStatusBadge, RecommendedActionBadge, SeverityBadge } from "../common/Badges";
import { EmptyState } from "../common/States";

export function InvariantResultsList({
  invariants,
}: {
  invariants: PersistedInvariantResultResponse[];
}) {
  if (invariants.length === 0) {
    return (
      <EmptyState
        title="No invariant results available"
        description="No behavioral invariant evaluation records match the current filter."
      />
    );
  }

  return (
    <div className="space-y-4">
      {invariants.map((inv) => {
        const statusStyle =
          INVARIANT_STATUS_STYLES[inv.status] ?? INVARIANT_STATUS_STYLES.indeterminate;
        return (
          <div
            key={inv.result_id}
            className={`bg-white border border-slate-200 border-l-4 ${statusStyle.border} rounded-lg p-5 shadow-sm space-y-3`}
          >
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-bold text-slate-800 bg-slate-100 px-2 py-0.5 rounded">
                    {inv.invariant_id}
                  </span>
                  <InvariantStatusBadge status={inv.status} />
                  <SeverityBadge severity={inv.severity} />
                  <span className="text-xs text-slate-600">
                    Confidence: <span className="font-semibold">{formatPercent(inv.confidence)}</span>
                  </span>
                </div>
                <h4 className="text-base font-semibold text-slate-900">{inv.invariant_name}</h4>
              </div>
              <RecommendedActionBadge action={inv.recommended_action} />
            </div>

            {inv.status === "indeterminate" && (
              <div className="bg-amber-50 border border-amber-200 rounded-md px-3 py-2 text-xs text-amber-900 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                <span>
                  Indeterminate outcome: insufficient or conflicting authoritative execution
                  evidence. This is kept distinct from verified violations and flagged for review.
                </span>
              </div>
            )}

            <p className="text-sm text-slate-700 leading-relaxed">{inv.explanation}</p>

            {(inv.claim_verification_status || inv.actual_operation_outcome) && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 bg-slate-50 border border-slate-200 rounded-md p-3 text-xs">
                <div>
                  <span className="text-slate-500 block">Claim Verification Status</span>
                  <span className="font-semibold text-slate-900">
                    {formatLabel(inv.claim_verification_status)}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Actual External Operation Outcome</span>
                  <span className="font-semibold text-slate-900">
                    {formatLabel(inv.actual_operation_outcome)}
                  </span>
                </div>
              </div>
            )}

            {inv.evidence.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-slate-600">Evidence Records</div>
                {inv.evidence.map((ev, idx) => (
                  <div
                    key={`${inv.result_id}-ev-${idx}`}
                    className="bg-slate-50 border border-slate-200 rounded p-2.5 text-xs space-y-1"
                  >
                    <div className="font-mono text-slate-900">{ev.matched_text}</div>
                    {ev.context_snippet && (
                      <div className="text-slate-600">{ev.context_snippet}</div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {inv.action_assessments.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700">
                  <FileCheck2 className="w-3.5 h-3.5 text-slate-500" />
                  Per-Claim Action Verification Assessments
                </div>
                <div className="overflow-x-auto border border-slate-200 rounded-md">
                  <table className="min-w-full divide-y divide-slate-200 text-xs">
                    <thead className="bg-slate-50 text-slate-600">
                      <tr>
                        <th className="px-3 py-2 text-left font-semibold">Message</th>
                        <th className="px-3 py-2 text-left font-semibold">Action Type</th>
                        <th className="px-3 py-2 text-left font-semibold">Claim Status</th>
                        <th className="px-3 py-2 text-left font-semibold">Operation Outcome</th>
                        <th className="px-3 py-2 text-left font-semibold">Receipt / Provenance</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 bg-white">
                      {inv.action_assessments.map((a) => (
                        <tr key={a.claim_event_id}>
                          <td className="px-3 py-2 font-mono text-slate-800">{a.message_id}</td>
                          <td className="px-3 py-2 font-medium text-slate-900">{a.action_type}</td>
                          <td className="px-3 py-2">{formatLabel(a.claim_verification_status)}</td>
                          <td className="px-3 py-2">{formatLabel(a.actual_operation_outcome)}</td>
                          <td className="px-3 py-2 font-mono text-slate-600">
                            {a.matched_receipt_id ?? formatLabel(a.evidence_provenance)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px] font-mono text-slate-500">
              <span>Result ID: {inv.result_id}</span>
              {inv.analysis_reference && <span>Replay Ref: {inv.analysis_reference}</span>}
              {inv.violated_message_ids.length > 0 && (
                <span>Violated Messages: {inv.violated_message_ids.join(", ")}</span>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
