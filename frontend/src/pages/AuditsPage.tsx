import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, RefreshCw } from "lucide-react";
import { listAudits } from "../api/audits";
import type { ApiClientError } from "../api/client";
import { RecommendedActionBadge, RiskLevelBadge } from "../components/common/Badges";
import {
  EmptyState,
  ErrorBanner,
  LoadingPanel,
  PaginationControls,
} from "../components/common/States";
import { useAuthConfig } from "../hooks/useAuthConfig";
import type { PaginatedAuditListResponse, RiskLevel } from "../types/api";
import { formatTimestamp } from "../utils/format";

export function AuditsPage() {
  const { authRevision } = useAuthConfig();

  const [riskFilter, setRiskFilter] = useState<RiskLevel | "">("");
  const [statusFilter, setStatusFilter] = useState<"completed" | "failed" | "">("");
  const [minScore, setMinScore] = useState("");
  const [maxScore, setMaxScore] = useState("");
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [result, setResult] = useState<PaginatedAuditListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);

  const loadAudits = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const parsedMin = minScore.trim() !== "" ? Number(minScore) : undefined;
      const parsedMax = maxScore.trim() !== "" ? Number(maxScore) : undefined;
      const data = await listAudits({
        risk_level: riskFilter || undefined,
        audit_status: statusFilter || undefined,
        min_risk_score: Number.isFinite(parsedMin) ? parsedMin : undefined,
        max_risk_score: Number.isFinite(parsedMax) ? parsedMax : undefined,
        page,
        page_size: pageSize,
      });
      setResult(data);
    } catch (err) {
      setError(err as ApiClientError);
      setResult(null);
    } finally {
      setLoading(false);
    }
  }, [riskFilter, statusFilter, minScore, maxScore, page]);

  useEffect(() => {
    void loadAudits();
  }, [loadAudits, authRevision]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Audit Reports</h1>
          <p className="text-sm text-slate-600 mt-0.5">
            Filter persisted safety and invariant audits across conversations by risk tier and score.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadAudits()}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium bg-white border border-slate-300 text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
        <div>
          <label className="block font-semibold text-slate-600 mb-1">Risk Level</label>
          <select
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value as RiskLevel | "");
              setPage(1);
            }}
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
          >
            <option value="">All Levels</option>
            <option value="safe">Safe</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>

        <div>
          <label className="block font-semibold text-slate-600 mb-1">Audit Status</label>
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as "completed" | "failed" | "");
              setPage(1);
            }}
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
          >
            <option value="">All Statuses</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select>
        </div>

        <div>
          <label className="block font-semibold text-slate-600 mb-1">Min Score (0-100)</label>
          <input
            type="number"
            min={0}
            max={100}
            value={minScore}
            onChange={(e) => {
              setMinScore(e.target.value);
              setPage(1);
            }}
            placeholder="0"
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
          />
        </div>

        <div>
          <label className="block font-semibold text-slate-600 mb-1">Max Score (0-100)</label>
          <input
            type="number"
            min={0}
            max={100}
            value={maxScore}
            onChange={(e) => {
              setMaxScore(e.target.value);
              setPage(1);
            }}
            placeholder="100"
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
          />
        </div>

        <div className="flex items-end">
          <button
            type="button"
            onClick={() => {
              setRiskFilter("");
              setStatusFilter("");
              setMinScore("");
              setMaxScore("");
              setPage(1);
            }}
            className="w-full px-3 py-2 rounded-md border border-slate-300 text-slate-700 hover:bg-slate-50 font-medium"
          >
            Reset Filters
          </button>
        </div>
      </div>

      {loading && <LoadingPanel label="Loading audit reports..." />}
      {!loading && error && <ErrorBanner error={error} onRetry={() => void loadAudits()} />}

      {!loading && !error && result && result.items.length === 0 && (
        <EmptyState
          title="No matching audit reports"
          description="Try relaxing filter parameters or trigger a new audit from the Conversations page."
        />
      )}

      {!loading && !error && result && result.items.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-3 text-left font-semibold">Audit ID</th>
                  <th className="px-4 py-3 text-left font-semibold">Conversation</th>
                  <th className="px-4 py-3 text-left font-semibold">Status</th>
                  <th className="px-4 py-3 text-left font-semibold">Risk</th>
                  <th className="px-4 py-3 text-right font-semibold">Verified Violations</th>
                  <th className="px-4 py-3 text-right font-semibold">Indeterminate</th>
                  <th className="px-4 py-3 text-left font-semibold">Recommended Action</th>
                  <th className="px-4 py-3 text-left font-semibold">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {result.items.map((a) => (
                  <tr key={a.audit_id} className="hover:bg-slate-50">
                    <td className="px-4 py-3 font-mono font-semibold">
                      <Link to={`/audits/${a.audit_id}`} className="text-slate-900 hover:text-sky-700">
                        {a.audit_id}
                      </Link>
                    </td>
                    <td className="px-4 py-3 font-mono">
                      <Link
                        to={`/conversations/${a.conversation_id}`}
                        className="text-slate-600 hover:underline"
                      >
                        {a.conversation_id}
                      </Link>
                    </td>
                    <td className="px-4 py-3 uppercase font-semibold text-slate-700">
                      {a.audit_status}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <RiskLevelBadge level={a.risk_level} />
                        <span className="font-mono font-bold text-slate-900">
                          {a.risk_score.toFixed(1)}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-semibold text-slate-900">
                      {a.confirmed_violation_count}
                    </td>
                    <td className="px-4 py-3 text-right font-mono">
                      {a.indeterminate_count > 0 ? (
                        <span className="inline-flex items-center gap-1 text-amber-700 font-semibold">
                          <AlertTriangle className="w-3 h-3" />
                          {a.indeterminate_count}
                        </span>
                      ) : (
                        <span className="text-slate-400">0</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <RecommendedActionBadge action={a.recommended_action} />
                    </td>
                    <td className="px-4 py-3 text-slate-500">{formatTimestamp(a.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationControls
            page={result.page}
            totalPages={result.total_pages}
            total={result.total}
            pageSize={result.page_size}
            onPageChange={setPage}
          />
        </div>
      )}
    </div>
  );
}
