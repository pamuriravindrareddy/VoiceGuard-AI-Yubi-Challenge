import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { getAuditFindings, listAudits } from "../api/audits";
import type { ApiClientError } from "../api/client";
import {
  EmptyState,
  ErrorBanner,
  LoadingPanel,
  PaginationControls,
} from "../components/common/States";
import { FindingsList } from "../components/findings/FindingsList";
import { useAuthConfig } from "../hooks/useAuthConfig";
import type {
  AuditSummaryResponse,
  DetectionSource,
  PaginatedFindingsResponse,
  Severity,
  ViolationCategory,
} from "../types/api";
import { formatLabel, formatTimestamp } from "../utils/format";

const CATEGORIES: ViolationCategory[] = [
  "prohibited_instruction",
  "unsafe_recommendation",
  "privacy_leak",
  "unauthorized_action",
  "confidential_disclosure",
  "constraint_violation",
  "invariant_violation",
  "compliance_risk",
  "systematic_failure",
];

const DETERMINISTIC_SOURCES: DetectionSource[] = [
  "deterministic_policy",
  "deterministic_privacy",
  "deterministic_invariant",
  "stateful_invariant_engine",
];

export function FindingsPage() {
  const { authRevision } = useAuthConfig();
  const [searchParams, setSearchParams] = useSearchParams();

  const [audits, setAudits] = useState<AuditSummaryResponse[]>([]);
  const [auditsLoading, setAuditsLoading] = useState(true);
  const [selectedAuditId, setSelectedAuditId] = useState<string>(
    () => searchParams.get("auditId") ?? ""
  );

  const [severity, setSeverity] = useState<Severity | "">("");
  const [category, setCategory] = useState<ViolationCategory | "">("");
  const [source, setSource] = useState<DetectionSource | "">("");
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [findingsPage, setFindingsPage] = useState<PaginatedFindingsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiClientError | null>(null);

  const loadAuditsList = useCallback(async () => {
    setAuditsLoading(true);
    setError(null);
    try {
      const list = await listAudits({ page: 1, page_size: 50 });
      setAudits(list.items);
      if (!selectedAuditId && list.items.length > 0) {
        const firstId = list.items[0].audit_id;
        setSelectedAuditId(firstId);
      }
    } catch (err) {
      setError(err as ApiClientError);
    } finally {
      setAuditsLoading(false);
    }
  }, [selectedAuditId]);

  useEffect(() => {
    void loadAuditsList();
  }, [loadAuditsList, authRevision]);

  const loadFindings = useCallback(async () => {
    if (!selectedAuditId) {
      setFindingsPage(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await getAuditFindings(selectedAuditId, {
        severity: severity || undefined,
        category: category || undefined,
        source: source || undefined,
        page,
        page_size: pageSize,
      });
      setFindingsPage(res);
    } catch (err) {
      setError(err as ApiClientError);
      setFindingsPage(null);
    } finally {
      setLoading(false);
    }
  }, [selectedAuditId, severity, category, source, page]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings, authRevision]);

  const handleAuditChange = (nextAuditId: string) => {
    setSelectedAuditId(nextAuditId);
    setPage(1);
    if (nextAuditId) {
      setSearchParams({ auditId: nextAuditId });
    } else {
      setSearchParams({});
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Findings Explorer</h1>
        <p className="text-sm text-slate-600 mt-0.5">
          Query verified deterministic policy and privacy violations using backend pagination and
          filters. AI advisories are excluded.
        </p>
      </div>

      {/* Selector & Filter Bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
        <div>
          <label className="block font-semibold text-slate-600 mb-1">Audit Execution</label>
          <select
            value={selectedAuditId}
            onChange={(e) => handleAuditChange(e.target.value)}
            disabled={auditsLoading || audits.length === 0}
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white font-mono"
          >
            {audits.length === 0 ? (
              <option value="">No audits available</option>
            ) : (
              audits.map((a) => (
                <option key={a.audit_id} value={a.audit_id}>
                  {a.conversation_id} ({a.risk_level} · {formatTimestamp(a.created_at)})
                </option>
              ))
            )}
          </select>
        </div>

        <div>
          <label className="block font-semibold text-slate-600 mb-1">Severity</label>
          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as Severity | "");
              setPage(1);
            }}
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
          >
            <option value="">All Severities</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>

        <div>
          <label className="block font-semibold text-slate-600 mb-1">Category</label>
          <select
            value={category}
            onChange={(e) => {
              setCategory(e.target.value as ViolationCategory | "");
              setPage(1);
            }}
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
          >
            <option value="">All Categories</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {formatLabel(c)}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block font-semibold text-slate-600 mb-1">Detection Source</label>
          <select
            value={source}
            onChange={(e) => {
              setSource(e.target.value as DetectionSource | "");
              setPage(1);
            }}
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
          >
            <option value="">All Deterministic Sources</option>
            {DETERMINISTIC_SOURCES.map((s) => (
              <option key={s} value={s}>
                {formatLabel(s)}
              </option>
            ))}
          </select>
        </div>
      </div>

      {(auditsLoading || loading) && <LoadingPanel label="Fetching persisted findings..." />}
      {!auditsLoading && !loading && error && (
        <ErrorBanner error={error} onRetry={() => void loadFindings()} />
      )}
      {!auditsLoading && !loading && !error && !selectedAuditId && (
        <EmptyState
          title="No audits available to inspect"
          description="Ingest a conversation and run an audit before exploring deterministic findings."
        />
      )}
      {!auditsLoading && !loading && !error && findingsPage && (
        <div className="space-y-4">
          <FindingsList findings={findingsPage.items} />
          <div className="border border-slate-200 rounded-lg overflow-hidden">
            <PaginationControls
              page={findingsPage.page}
              totalPages={findingsPage.total_pages}
              total={findingsPage.total}
              pageSize={findingsPage.page_size}
              onPageChange={setPage}
            />
          </div>
        </div>
      )}
    </div>
  );
}
