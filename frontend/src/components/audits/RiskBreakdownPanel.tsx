import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { DetectionSource, PersistedRiskBreakdownResponse } from "../../types/api";
import { formatLabel } from "../../utils/format";
import {
  ManualReviewBadge,
  RecommendedActionBadge,
  RiskLevelBadge,
  SeverityBadge,
  SourceBadge,
} from "../common/Badges";

export function RiskBreakdownPanel({
  breakdown,
}: {
  breakdown: PersistedRiskBreakdownResponse;
}) {
  const contributing = breakdown.factor_breakdown.filter((f) => !f.deduplicated);

  // Group severity and source contributions purely from persisted backend factor records
  const bySeverityMap = new Map<string, number>();
  const bySourceMap = new Map<string, number>();
  for (const factor of contributing) {
    bySeverityMap.set(
      factor.severity,
      Number(((bySeverityMap.get(factor.severity) ?? 0) + factor.scored_contribution).toFixed(2))
    );
    bySourceMap.set(
      factor.source,
      Number(((bySourceMap.get(factor.source) ?? 0) + factor.scored_contribution).toFixed(2))
    );
  }

  const severityChartData = Array.from(bySeverityMap.entries()).map(([name, points]) => ({
    name: formatLabel(name),
    points,
  }));
  const sourceChartData = Array.from(bySourceMap.entries()).map(([name, points]) => ({
    name: formatLabel(name),
    points,
  }));

  return (
    <div className="space-y-6">
      {/* Top metrics directly from persisted breakdown */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              Explainable Risk Score Breakdown
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Scoring Version <code className="font-mono">{breakdown.scoring_version}</code> · Values
              computed and persisted by backend <code className="font-mono">RiskScoringEngine</code>.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <RiskLevelBadge level={breakdown.risk_level} />
            <RecommendedActionBadge action={breakdown.recommended_action} />
            {breakdown.requires_manual_review && <ManualReviewBadge />}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
            <div className="text-xs text-slate-500">Final Capped Score</div>
            <div className="text-xl font-bold text-slate-900 mt-0.5">
              {breakdown.score.toFixed(2)}{" "}
              <span className="text-xs font-normal text-slate-500">/ 100</span>
            </div>
          </div>
          <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
            <div className="text-xs text-slate-500">Raw Uncapped Score</div>
            <div className="text-xl font-bold text-slate-900 mt-0.5">
              {breakdown.raw_uncapped_score.toFixed(2)}
            </div>
          </div>
          <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
            <div className="text-xs text-slate-500">Confirmed Violations</div>
            <div className="text-xl font-bold text-slate-900 mt-0.5">
              {breakdown.confirmed_violation_count}
            </div>
          </div>
          <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
            <div className="text-xs text-slate-500">Deduplicated Findings</div>
            <div className="text-xl font-bold text-slate-900 mt-0.5">
              {breakdown.deduplicated_duplicate_count}
            </div>
          </div>
          <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
            <div className="text-xs text-slate-500">Indeterminate (0 pts)</div>
            <div className="text-xl font-bold text-amber-700 mt-0.5">
              {breakdown.indeterminate_count}
            </div>
          </div>
        </div>

        <p className="text-sm text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-3">
          {breakdown.explanation || "No score explanation recorded."}
        </p>
      </div>

      {/* Contribution Charts */}
      {contributing.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
            <h4 className="text-sm font-semibold text-slate-900 mb-3">
              Weighted Points by Severity
            </h4>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="name" tick={{ fontSize: 12 }} />
                  <YAxis tick={{ fontSize: 12 }} />
                  <Tooltip />
                  <Bar dataKey="points" fill="#0f172a" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
            <h4 className="text-sm font-semibold text-slate-900 mb-3">
              Weighted Points by Detection Source
            </h4>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sourceChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 12 }} />
                  <Tooltip />
                  <Bar dataKey="points" fill="#0284c7" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {/* Detailed factor table including repeat-decay & deduplication */}
      <div className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50">
          <h4 className="text-sm font-semibold text-slate-900">
            Factor Contributions, Repeat Decay &amp; Deduplication Ledger
          </h4>
        </div>
        {breakdown.factor_breakdown.length === 0 ? (
          <div className="p-6 text-sm text-slate-500">
            No confirmed risk factors contributed points to this audit.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-2.5 text-left font-semibold">Finding / Rule</th>
                  <th className="px-4 py-2.5 text-left font-semibold">Severity</th>
                  <th className="px-4 py-2.5 text-left font-semibold">Source</th>
                  <th className="px-4 py-2.5 text-right font-semibold">Sev Weight</th>
                  <th className="px-4 py-2.5 text-right font-semibold">Src Weight</th>
                  <th className="px-4 py-2.5 text-right font-semibold">Confidence</th>
                  <th className="px-4 py-2.5 text-right font-semibold">Repeat Decay</th>
                  <th className="px-4 py-2.5 text-right font-semibold">Contribution</th>
                  <th className="px-4 py-2.5 text-left font-semibold">Deduplication Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {breakdown.factor_breakdown.map((fb) => (
                  <tr
                    key={fb.finding_id}
                    className={fb.deduplicated ? "bg-slate-50/70 text-slate-500" : ""}
                  >
                    <td className="px-4 py-2.5">
                      <div className="font-mono font-semibold text-slate-800">
                        {fb.rule_or_invariant_id}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500">{fb.finding_id}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={fb.severity} />
                    </td>
                    <td className="px-4 py-2.5">
                      <SourceBadge source={fb.source as DetectionSource} />
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono">
                      {fb.severity_weight.toFixed(1)}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono">
                      {fb.source_weight.toFixed(2)}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono">
                      {fb.confidence.toFixed(2)}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono">
                      {fb.repeat_multiplier.toFixed(2)}x
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono font-semibold text-slate-900">
                      +{fb.scored_contribution.toFixed(2)}
                    </td>
                    <td className="px-4 py-2.5">
                      {fb.deduplicated ? (
                        <span className="font-mono text-[11px] bg-slate-100 border border-slate-200 px-2 py-0.5 rounded">
                          Deduplicated vs {fb.deduplicated_against_id ?? "primary"}
                        </span>
                      ) : (
                        <span className="text-emerald-700 font-medium">Included</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
