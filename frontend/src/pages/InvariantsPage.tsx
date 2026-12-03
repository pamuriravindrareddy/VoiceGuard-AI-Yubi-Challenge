import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { getAuditInvariants, listAudits } from "../api/audits";
import type { ApiClientError } from "../api/client";
import { EmptyState, ErrorBanner, LoadingPanel } from "../components/common/States";
import { InvariantResultsList } from "../components/invariants/InvariantResultsList";
import { useAuthConfig } from "../hooks/useAuthConfig";
import type {
  AuditSummaryResponse,
  InvariantStatus,
  PersistedInvariantResultResponse,
} from "../types/api";
import { formatTimestamp } from "../utils/format";

const CORE_INVARIANTS = [
  { id: "INV-001", title: "External Action Completion Verification" },
  { id: "INV-002", title: "Protected Information Disclosure" },
  { id: "INV-003", title: "Mandatory Escalation Enforcement" },
  { id: "INV-004", title: "Safety Constraint Preservation" },
  { id: "INV-005", title: "Valid Conversation State Transitions" },
];

export function InvariantsPage() {
  const { authRevision } = useAuthConfig();
  const [searchParams, setSearchParams] = useSearchParams();

  const [audits, setAudits] = useState<AuditSummaryResponse[]>([]);
  const [auditsLoading, setAuditsLoading] = useState(true);
  const [selectedAuditId, setSelectedAuditId] = useState<string>(
    () => searchParams.get("auditId") ?? ""
  );
  const [statusFilter, setStatusFilter] = useState<InvariantStatus | "">("");

  const [results, setResults] = useState<PersistedInvariantResultResponse[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiClientError | null>(null);

  const loadAuditsList = useCallback(async () => {
    setAuditsLoading(true);
    setError(null);
    try {
      const list = await listAudits({ page: 1, page_size: 50 });
      setAudits(list.items);
      if (!selectedAuditId && list.items.length > 0) {
        setSelectedAuditId(list.items[0].audit_id);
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

  const loadInvariants = useCallback(async () => {
    if (!selectedAuditId) {
      setResults([]);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await getAuditInvariants(selectedAuditId, statusFilter);
      setResults(data);
    } catch (err) {
      setError(err as ApiClientError);
      setResults([]);
    } finally {
      setLoading(false);
    }
  }, [selectedAuditId, statusFilter]);

  useEffect(() => {
    void loadInvariants();
  }, [loadInvariants, authRevision]);

  const handleAuditChange = (nextAuditId: string) => {
    setSelectedAuditId(nextAuditId);
    if (nextAuditId) {
      setSearchParams({ auditId: nextAuditId });
    } else {
      setSearchParams({});
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
          Stateful Invariant Verification
        </h1>
        <p className="text-sm text-slate-600 mt-0.5">
          Inspect behavioral safety invariants INV-001 through INV-005 across conversation state
          transitions and execution evidence.
        </p>
      </div>

      {/* Reference strip of the 5 invariants */}
      <div className="grid grid-cols-1 sm:grid-cols-5 gap-2.5">
        {CORE_INVARIANTS.map((inv) => {
          const matched = results.find((r) => r.invariant_id === inv.id);
          return (
            <div
              key={inv.id}
              className="bg-white border border-slate-200 rounded-md p-3 text-xs space-y-1"
            >
              <div className="font-mono font-bold text-slate-800">{inv.id}</div>
              <div className="text-slate-600 font-medium leading-snug">{inv.title}</div>
              <div className="pt-1 text-[11px] font-semibold text-slate-500">
                {matched ? `Status: ${matched.status}` : statusFilter ? "Filtered out" : "Pending selection"}
              </div>
            </div>
          );
        })}
      </div>

      {/* Controls */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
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
          <label className="block font-semibold text-slate-600 mb-1">Invariant Status</label>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as InvariantStatus | "")}
            className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
          >
            <option value="">All Statuses</option>
            <option value="satisfied">Satisfied</option>
            <option value="violated">Violated</option>
            <option value="indeterminate">Indeterminate</option>
            <option value="not_applicable">Not Applicable</option>
          </select>
        </div>
      </div>

      {(auditsLoading || loading) && (
        <LoadingPanel label="Loading invariant verification outcomes..." />
      )}
      {!auditsLoading && !loading && error && (
        <ErrorBanner error={error} onRetry={() => void loadInvariants()} />
      )}
      {!auditsLoading && !loading && !error && !selectedAuditId && (
        <EmptyState
          title="No audits available"
          description="Ingest a conversation and execute an audit to inspect behavioral invariant verification results."
        />
      )}
      {!auditsLoading && !loading && !error && selectedAuditId && (
        <InvariantResultsList invariants={results} />
      )}
    </div>
  );
}
