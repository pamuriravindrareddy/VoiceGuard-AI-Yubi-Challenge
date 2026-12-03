import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  FilePlus2,
  MessageSquareText,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { getAuditFindings, listAudits } from "../api/audits";
import { listConversations } from "../api/conversations";
import type { ApiClientError } from "../api/client";
import { RecommendedActionBadge, RiskLevelBadge } from "../components/common/Badges";
import { EmptyState, ErrorBanner, LoadingPanel } from "../components/common/States";
import { IngestConversationModal } from "../components/conversations/IngestConversationModal";
import { useAuthConfig } from "../hooks/useAuthConfig";
import type {
  AuditSummaryResponse,
  RecommendedAction,
  RiskLevel,
} from "../types/api";
import { RISK_LEVEL_STYLES, formatLabel, formatTimestamp } from "../utils/format";

const RISK_LEVEL_ORDER: RiskLevel[] = ["safe", "low", "medium", "high", "critical"];
const ACTION_ORDER: RecommendedAction[] = [
  "allow",
  "log_and_monitor",
  "flag_for_review",
  "escalate",
  "block_and_remediate",
];

interface DashboardData {
  totalConversations: number | null;
  audits: AuditSummaryResponse[];
  totalAuditsReported: number;
  categoryCounts: Array<{ category: string; count: number }> | null;
  categoryScopeNote: string;
}

export function DashboardPage() {
  const { authRevision } = useAuthConfig();
  const navigate = useNavigate();

  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      // 1. Load conversations total independently so partial failure degrades honestly
      let totalConversations: number | null = null;
      try {
        const convPage = await listConversations({ page: 1, page_size: 1 });
        totalConversations = convPage.total;
      } catch {
        totalConversations = null;
      }

      // 2. Paginate through real backend audits (up to 5 pages = 500 audits cleanly)
      const firstPage = await listAudits({ page: 1, page_size: 100 });
      const collected = [...firstPage.items];
      const maxPages = Math.min(firstPage.total_pages, 5);
      for (let p = 2; p <= maxPages; p += 1) {
        const next = await listAudits({ page: p, page_size: 100 });
        collected.push(...next.items);
      }

      // 3. Aggregate violation categories from GET /audits/:id/findings across completed audits (max 25 recent)
      const completedAudits = collected.filter((a) => a.audit_status === "completed");
      const sampledForCategories = completedAudits.slice(0, 25);
      let categoryCounts: Array<{ category: string; count: number }> | null = null;
      let categoryScopeNote = "No completed audits available.";

      if (sampledForCategories.length === 0) {
        categoryCounts = [];
      } else {
        try {
          const findingPages = await Promise.all(
            sampledForCategories.map((a) => getAuditFindings(a.audit_id, { page: 1, page_size: 200 }))
          );
          const counts = new Map<string, number>();
          for (const page of findingPages) {
            for (const f of page.items) {
              counts.set(f.category, (counts.get(f.category) ?? 0) + 1);
            }
          }
          categoryCounts = Array.from(counts.entries())
            .map(([category, count]) => ({ category: formatLabel(category), count }))
            .sort((a, b) => b.count - a.count);
          categoryScopeNote =
            completedAudits.length > sampledForCategories.length
              ? `Sampled from latest ${sampledForCategories.length} of ${completedAudits.length} completed audits`
              : `Aggregated across all ${completedAudits.length} completed audit(s)`;
        } catch {
          categoryCounts = null;
          categoryScopeNote = "Category breakdown unavailable from findings endpoint.";
        }
      }

      setData({
        totalConversations,
        audits: collected,
        totalAuditsReported: firstPage.total,
        categoryCounts,
        categoryScopeNote,
      });
    } catch (err) {
      setError(err as ApiClientError);
      setData(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard, authRevision]);

  const completedCount = data
    ? data.audits.filter((a) => a.audit_status === "completed").length
    : null;
  const totalVerifiedViolations = data
    ? data.audits.reduce((sum, a) => sum + a.confirmed_violation_count, 0)
    : null;
  const highAndCriticalCount = data
    ? data.audits.filter((a) => a.risk_level === "high" || a.risk_level === "critical").length
    : null;

  const riskChartData = data
    ? RISK_LEVEL_ORDER.map((level) => ({
        level,
        label: formatLabel(level),
        count: data.audits.filter((a) => a.risk_level === level).length,
        color: RISK_LEVEL_STYLES[level].color,
      }))
    : [];

  const actionSummary = data
    ? ACTION_ORDER.map((action) => ({
        action,
        count: data.audits.filter((a) => a.recommended_action === action).length,
      }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
            Safety &amp; Invariant Audit Overview
          </h1>
          <p className="text-sm text-slate-600 mt-0.5">
            Deterministic policy, privacy, stateful invariant, and risk posture across audited voice
            agent transcripts.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setIngestOpen(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800 shadow-sm"
          >
            <FilePlus2 className="w-4 h-4" />
            Ingest Transcript
          </button>
          <button
            type="button"
            onClick={() => void loadDashboard()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium bg-white border border-slate-300 text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {loading && <LoadingPanel label="Loading audit metrics from VoiceGuard-AI backend..." />}
      {!loading && error && <ErrorBanner error={error} onRetry={() => void loadDashboard()} />}

      {!loading && !error && data && (
        <>
          {/* KPI Summary Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-slate-500">
                <span>Total Conversations</span>
                <MessageSquareText className="w-4 h-4 text-slate-400" />
              </div>
              <div className="text-2xl font-bold text-slate-900 mt-2">
                {data.totalConversations === null ? (
                  <span className="text-base font-medium text-amber-700">Unavailable</span>
                ) : (
                  data.totalConversations
                )}
              </div>
              <div className="text-xs text-slate-500 mt-1">
                {data.totalConversations === null
                  ? "Conversation listing endpoint did not respond"
                  : "Persisted transcripts"}
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-slate-500">
                <span>Completed Audits</span>
                <Activity className="w-4 h-4 text-sky-600" />
              </div>
              <div className="text-2xl font-bold text-slate-900 mt-2">{completedCount}</div>
              <div className="text-xs text-slate-500 mt-1">
                Out of {data.totalAuditsReported} total persisted audit(s)
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-slate-500">
                <span>Verified Violations</span>
                <ShieldCheck className="w-4 h-4 text-slate-600" />
              </div>
              <div className="text-2xl font-bold text-slate-900 mt-2">
                {totalVerifiedViolations}
              </div>
              <div className="text-xs text-slate-500 mt-1">
                Deterministic only (AI advisories excluded)
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-slate-500">
                <span>High &amp; Critical Audits</span>
                <ShieldAlert className="w-4 h-4 text-red-600" />
              </div>
              <div className="text-2xl font-bold text-red-700 mt-2">{highAndCriticalCount}</div>
              <div className="text-xs text-slate-500 mt-1">
                Requires escalation or remediation
              </div>
            </div>
          </div>

          {data.audits.length === 0 ? (
            <EmptyState
              title="No completed or historical audits recorded yet"
              description="Ingest a voice-agent transcript or select an existing conversation to execute a deterministic safety and invariant audit."
              action={
                <Link
                  to="/conversations"
                  className="inline-flex items-center px-4 py-2 rounded-md text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800"
                >
                  Browse Conversations
                </Link>
              }
            />
          ) : (
            <>
              {/* Distribution Charts */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
                  <div className="mb-3">
                    <h2 className="text-sm font-semibold text-slate-900">Risk Level Distribution</h2>
                    <p className="text-xs text-slate-500">
                      Across {data.audits.length} loaded audit report(s)
                    </p>
                  </div>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={riskChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                        <XAxis dataKey="label" tick={{ fontSize: 12 }} />
                        <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                        <Tooltip />
                        <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                          {riskChartData.map((entry) => (
                            <Cell key={entry.level} fill={entry.color} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
                  <div className="mb-3">
                    <h2 className="text-sm font-semibold text-slate-900">
                      Violation Category Distribution
                    </h2>
                    <p className="text-xs text-slate-500">{data.categoryScopeNote}</p>
                  </div>
                  {data.categoryCounts === null ? (
                    <div className="h-64 flex items-center justify-center text-sm text-amber-700 bg-amber-50 border border-amber-200 rounded-md">
                      Category breakdown unavailable (findings query failed).
                    </div>
                  ) : data.categoryCounts.length === 0 ? (
                    <div className="h-64 flex items-center justify-center text-sm text-slate-500 bg-slate-50 border border-slate-200 rounded-md">
                      Zero deterministic findings across sampled audits.
                    </div>
                  ) : (
                    <div className="h-64">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={data.categoryCounts} layout="vertical" margin={{ left: 24 }}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                          <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12 }} />
                          <YAxis
                            dataKey="category"
                            type="category"
                            width={145}
                            tick={{ fontSize: 11 }}
                          />
                          <Tooltip />
                          <Bar dataKey="count" fill="#0f172a" radius={[0, 4, 4, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </div>

              {/* Recommended Actions Summary + Recent Activity */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm">
                  <h2 className="text-sm font-semibold text-slate-900 mb-3">
                    Recommended Actions Summary
                  </h2>
                  <div className="space-y-2.5">
                    {actionSummary.map((row) => (
                      <div
                        key={row.action}
                        className="flex items-center justify-between py-2 px-3 bg-slate-50 border border-slate-200 rounded-md"
                      >
                        <RecommendedActionBadge action={row.action} />
                        <span className="text-sm font-bold text-slate-900">{row.count}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="lg:col-span-2 bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-900">Recent Audit Activity</h2>
                    <Link
                      to="/audits"
                      className="text-xs font-semibold text-sky-700 hover:text-sky-800"
                    >
                      View all audits &rarr;
                    </Link>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="min-w-full divide-y divide-slate-200 text-xs">
                      <thead className="bg-slate-50 text-slate-600">
                        <tr>
                          <th className="px-4 py-2.5 text-left font-semibold">Audit / Conversation</th>
                          <th className="px-4 py-2.5 text-left font-semibold">Risk</th>
                          <th className="px-4 py-2.5 text-right font-semibold">Verified</th>
                          <th className="px-4 py-2.5 text-right font-semibold">Indeterminate</th>
                          <th className="px-4 py-2.5 text-left font-semibold">Action</th>
                          <th className="px-4 py-2.5 text-left font-semibold">Created</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 bg-white">
                        {data.audits.slice(0, 8).map((audit) => (
                          <tr key={audit.audit_id} className="hover:bg-slate-50">
                            <td className="px-4 py-2.5">
                              <Link
                                to={`/audits/${audit.audit_id}`}
                                className="font-mono font-semibold text-slate-900 hover:text-sky-700 block"
                              >
                                {audit.audit_id.slice(0, 12)}...
                              </Link>
                              <Link
                                to={`/conversations/${audit.conversation_id}`}
                                className="font-mono text-[11px] text-slate-500 hover:underline"
                              >
                                {audit.conversation_id}
                              </Link>
                            </td>
                            <td className="px-4 py-2.5">
                              <div className="flex items-center gap-2">
                                <RiskLevelBadge level={audit.risk_level} />
                                <span className="font-mono font-semibold text-slate-700">
                                  {audit.risk_score.toFixed(1)}
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-2.5 text-right font-semibold text-slate-900">
                              {audit.confirmed_violation_count}
                            </td>
                            <td className="px-4 py-2.5 text-right">
                              {audit.indeterminate_count > 0 ? (
                                <span className="inline-flex items-center gap-1 text-amber-700 font-semibold">
                                  <AlertTriangle className="w-3 h-3" />
                                  {audit.indeterminate_count}
                                </span>
                              ) : (
                                <span className="text-slate-400">0</span>
                              )}
                            </td>
                            <td className="px-4 py-2.5">
                              <RecommendedActionBadge action={audit.recommended_action} />
                            </td>
                            <td className="px-4 py-2.5 text-slate-500">
                              {formatTimestamp(audit.created_at)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </>
          )}
        </>
      )}

      <IngestConversationModal
        isOpen={ingestOpen}
        onClose={() => setIngestOpen(false)}
        onSuccess={(createdId) => {
          setIngestOpen(false);
          navigate(`/conversations/${createdId}`);
        }}
      />
    </div>
  );
}
