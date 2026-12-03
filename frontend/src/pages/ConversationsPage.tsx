import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { FilePlus2, Loader2, Play, Search } from "lucide-react";
import { startAudit } from "../api/audits";
import type { ApiClientError } from "../api/client";
import { listConversations } from "../api/conversations";
import { RiskLevelBadge } from "../components/common/Badges";
import {
  EmptyState,
  ErrorBanner,
  LoadingPanel,
  PaginationControls,
} from "../components/common/States";
import { IngestConversationModal } from "../components/conversations/IngestConversationModal";
import { useAuthConfig } from "../hooks/useAuthConfig";
import type { PaginatedConversationListResponse, RiskLevel } from "../types/api";
import { formatTimestamp } from "../utils/format";

export function ConversationsPage() {
  const { authRevision } = useAuthConfig();
  const navigate = useNavigate();

  const [searchInput, setSearchInput] = useState("");
  const [appliedSearch, setAppliedSearch] = useState("");
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [result, setResult] = useState<PaginatedConversationListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [auditingId, setAuditingId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<ApiClientError | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);

  const loadConversations = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await listConversations({
        search: appliedSearch || undefined,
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
  }, [appliedSearch, page]);

  useEffect(() => {
    void loadConversations();
  }, [loadConversations, authRevision]);

  const handleSearch = (e: FormEvent) => {
    e.preventDefault();
    setPage(1);
    setAppliedSearch(searchInput.trim());
  };

  const handleRunAudit = async (conversationId: string) => {
    setAuditingId(conversationId);
    setActionError(null);
    try {
      const report = await startAudit(conversationId, {});
      navigate(`/audits/${report.audit_id}`);
    } catch (err) {
      setActionError(err as ApiClientError);
    } finally {
      setAuditingId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Conversations</h1>
          <p className="text-sm text-slate-600 mt-0.5">
            Inspect ingested voice transcripts, audit statuses, and launch safety evaluations.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setIngestOpen(true)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800 shadow-sm"
        >
          <FilePlus2 className="w-4 h-4" />
          Ingest Transcript
        </button>
      </div>

      <form onSubmit={handleSearch} className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search by conversation_id, external_id, or agent_id..."
            className="w-full pl-9 pr-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900"
          />
        </div>
        <button
          type="submit"
          className="px-4 py-2 text-xs font-semibold bg-slate-900 text-white rounded-md hover:bg-slate-800"
        >
          Search
        </button>
        {appliedSearch && (
          <button
            type="button"
            onClick={() => {
              setSearchInput("");
              setAppliedSearch("");
              setPage(1);
            }}
            className="px-3 py-2 text-xs font-medium text-slate-600 bg-white border border-slate-300 rounded-md hover:bg-slate-50"
          >
            Clear
          </button>
        )}
      </form>

      {actionError && (
        <ErrorBanner
          title="Failed to run audit for conversation"
          error={actionError}
          onRetry={() => setActionError(null)}
        />
      )}

      {loading && <LoadingPanel label="Fetching ingested conversations..." />}
      {!loading && error && (
        <ErrorBanner error={error} onRetry={() => void loadConversations()} />
      )}

      {!loading && !error && result && result.items.length === 0 && (
        <EmptyState
          title="No conversations found"
          description={
            appliedSearch
              ? `No transcripts matched search '${appliedSearch}'.`
              : "No voice-agent transcripts have been ingested yet."
          }
          action={
            !appliedSearch && (
              <button
                type="button"
                onClick={() => setIngestOpen(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800"
              >
                <FilePlus2 className="w-4 h-4" />
                Ingest First Transcript
              </button>
            )
          }
        />
      )}

      {!loading && !error && result && result.items.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-3 text-left font-semibold">Conversation ID</th>
                  <th className="px-4 py-3 text-left font-semibold">Agent / Channel</th>
                  <th className="px-4 py-3 text-right font-semibold">Messages</th>
                  <th className="px-4 py-3 text-left font-semibold">Audit Status</th>
                  <th className="px-4 py-3 text-left font-semibold">Created</th>
                  <th className="px-4 py-3 text-right font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {result.items.map((convo) => (
                  <tr key={convo.conversation_id} className="hover:bg-slate-50">
                    <td className="px-4 py-3">
                      <Link
                        to={`/conversations/${convo.conversation_id}`}
                        className="font-mono font-semibold text-slate-900 hover:text-sky-700"
                      >
                        {convo.conversation_id}
                      </Link>
                      {convo.external_id && (
                        <div className="text-[11px] text-slate-500 font-mono">
                          ext: {convo.external_id}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-800">
                        {convo.agent_id || "Unavailable"}
                      </div>
                      <div className="text-[11px] text-slate-500 uppercase">{convo.channel}</div>
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-semibold text-slate-800">
                      {convo.message_count}
                    </td>
                    <td className="px-4 py-3">
                      {convo.latest_audit_id && convo.latest_risk_level ? (
                        <div className="flex items-center gap-2">
                          <RiskLevelBadge level={convo.latest_risk_level as RiskLevel} />
                          <span className="font-mono text-slate-700">
                            {convo.latest_risk_score?.toFixed(1)}
                          </span>
                          <span className="text-slate-400">({convo.audit_count}x)</span>
                        </div>
                      ) : (
                        <span className="inline-flex px-2 py-0.5 rounded bg-slate-100 text-slate-600 border border-slate-200 font-medium">
                          Not Yet Audited
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-600">
                      {formatTimestamp(convo.created_at)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <Link
                          to={`/conversations/${convo.conversation_id}`}
                          className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 font-medium"
                        >
                          Inspect
                        </Link>
                        {convo.latest_audit_id && (
                          <Link
                            to={`/audits/${convo.latest_audit_id}`}
                            className="px-2.5 py-1 rounded border border-sky-200 bg-sky-50 text-sky-800 hover:bg-sky-100 font-medium"
                          >
                            Latest Audit
                          </Link>
                        )}
                        <button
                          type="button"
                          disabled={auditingId === convo.conversation_id}
                          onClick={() => void handleRunAudit(convo.conversation_id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 text-white hover:bg-slate-800 font-semibold disabled:opacity-50"
                        >
                          {auditingId === convo.conversation_id ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <Play className="w-3 h-3" />
                          )}
                          Run Audit
                        </button>
                      </div>
                    </td>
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
