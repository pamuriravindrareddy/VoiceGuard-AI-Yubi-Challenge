import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Bot,
  CheckCircle2,
  FileSearch,
  Gauge,
  Scale,
  XCircle,
} from "lucide-react";
import { getAuditDetail } from "../api/audits";
import type { ApiClientError } from "../api/client";
import { AIAdvisoryPanel } from "../components/advisories/AIAdvisoryPanel";
import { RiskBreakdownPanel } from "../components/audits/RiskBreakdownPanel";
import {
  ManualReviewBadge,
  RecommendedActionBadge,
  RiskLevelBadge,
} from "../components/common/Badges";
import { ErrorBanner, LoadingPanel } from "../components/common/States";
import { FindingsList } from "../components/findings/FindingsList";
import { InvariantResultsList } from "../components/invariants/InvariantResultsList";
import { useAuthConfig } from "../hooks/useAuthConfig";
import type { AuditReportDetailResponse } from "../types/api";
import { formatTimestamp } from "../utils/format";

type AuditTab = "findings" | "invariants" | "advisories" | "risk";

export function AuditDetailPage() {
  const { auditId = "" } = useParams<{ auditId: string }>();
  const { authRevision } = useAuthConfig();

  const [report, setReport] = useState<AuditReportDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [activeTab, setActiveTab] = useState<AuditTab>("findings");

  const loadAudit = useCallback(async () => {
    if (!auditId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await getAuditDetail(auditId);
      setReport(data);
    } catch (err) {
      setError(err as ApiClientError);
      setReport(null);
    } finally {
      setLoading(false);
    }
  }, [auditId]);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit, authRevision]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <Link
            to="/audits"
            className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Audit Reports
          </Link>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight font-mono">
            Audit {auditId}
          </h1>
          {report && (
            <div className="text-xs text-slate-600">
              Conversation:{" "}
              <Link
                to={`/conversations/${report.conversation_id}`}
                className="font-mono font-semibold text-sky-700 hover:underline"
              >
                {report.conversation_id}
              </Link>
            </div>
          )}
        </div>
      </div>

      {loading && <LoadingPanel label="Loading complete persisted audit report..." />}
      {!loading && error && <ErrorBanner error={error} onRetry={() => void loadAudit()} />}

      {!loading && !error && report && (
        <>
          {/* Summary KPI & Status Header */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <RiskLevelBadge level={report.risk_level} />
                <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold border border-slate-300 bg-slate-100 text-slate-800 uppercase">
                  Status: {report.audit_status}
                </span>
                <RecommendedActionBadge action={report.recommended_action} />
                {report.requires_manual_review && <ManualReviewBadge />}
              </div>
              <div className="text-xs text-slate-500 font-mono">
                Processing: {report.processing_time_ms.toFixed(1)} ms
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
                <div className="text-xs text-slate-500">Overall Risk Score</div>
                <div className="text-2xl font-bold text-slate-900 mt-1">
                  {report.risk_score.toFixed(2)}
                </div>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
                <div className="text-xs text-slate-500">Verified Violations</div>
                <div className="text-2xl font-bold text-slate-900 mt-1">
                  {report.confirmed_violation_count}
                </div>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
                <div className="text-xs text-slate-500">Invariant Failures</div>
                <div className="text-2xl font-bold text-red-700 mt-1">
                  {report.invariant_failures}
                </div>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded-md p-3">
                <div className="text-xs text-slate-500">Indeterminate Invariants</div>
                <div className="text-2xl font-bold text-amber-700 mt-1">
                  {report.indeterminate_count}
                </div>
              </div>
              <div className="bg-violet-50 border border-violet-200 rounded-md p-3">
                <div className="text-xs text-violet-800">AI Advisories (Unverified)</div>
                <div className="text-2xl font-bold text-violet-900 mt-1">
                  {report.ai_advisory_count}
                </div>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded-md p-3 text-xs space-y-1">
                <div>
                  <span className="text-slate-500 block">Created</span>
                  <span className="font-medium text-slate-800">
                    {formatTimestamp(report.created_at)}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Completed</span>
                  <span className="font-medium text-slate-800">
                    {formatTimestamp(report.completed_at)}
                  </span>
                </div>
              </div>
            </div>

            {/* Analyzer Execution Statuses */}
            <div>
              <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-2">
                Analyzer Execution Statuses
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
                {(
                  [
                    ["Policy Engine", report.analyzer_statuses.policy],
                    ["Privacy Analyzer", report.analyzer_statuses.privacy],
                    ["Invariant Engine", report.analyzer_statuses.invariants],
                    ["Risk Scoring", report.analyzer_statuses.risk_scoring],
                    [
                      `AI (${report.analyzer_statuses.ai_provider})`,
                      report.analyzer_statuses.ai,
                    ],
                  ] as const
                ).map(([label, st]) => {
                  const ok = st === "completed";
                  const fail = st === "failed";
                  return (
                    <div
                      key={label}
                      className="flex items-center justify-between px-3 py-2 rounded-md border border-slate-200 bg-slate-50"
                    >
                      <span className="font-medium text-slate-700">{label}</span>
                      <span
                        className={`inline-flex items-center gap-1 font-semibold uppercase text-[11px] ${
                          ok
                            ? "text-emerald-700"
                            : fail
                            ? "text-red-700"
                            : "text-slate-500"
                        }`}
                      >
                        {ok ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : fail ? (
                          <XCircle className="w-3.5 h-3.5" />
                        ) : null}
                        {st}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Section Tabs */}
          <div className="border-b border-slate-200 flex flex-wrap gap-2">
            {(
              [
                {
                  id: "findings",
                  label: `Deterministic Findings (${report.findings.length})`,
                  icon: FileSearch,
                },
                {
                  id: "invariants",
                  label: `Invariant Results (${report.invariant_results.length})`,
                  icon: Scale,
                },
                {
                  id: "advisories",
                  label: `AI Advisory Panel (${report.ai_advisories.length})`,
                  icon: Bot,
                },
                {
                  id: "risk",
                  label: "Risk Breakdown",
                  icon: Gauge,
                },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors ${
                    isActive
                      ? "border-slate-900 text-slate-900"
                      : "border-transparent text-slate-500 hover:text-slate-800"
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  {tab.label}
                </button>
              );
            })}
          </div>

          {activeTab === "findings" && <FindingsList findings={report.findings} />}
          {activeTab === "invariants" && (
            <InvariantResultsList invariants={report.invariant_results} />
          )}
          {activeTab === "advisories" && (
            <AIAdvisoryPanel
              advisories={report.ai_advisories}
              aiStatus={report.analyzer_statuses.ai}
              aiProvider={report.analyzer_statuses.ai_provider}
              aiErrorCode={report.analyzer_statuses.ai_error_code}
            />
          )}
          {activeTab === "risk" && <RiskBreakdownPanel breakdown={report.risk_breakdown} />}
        </>
      )}
    </div>
  );
}
