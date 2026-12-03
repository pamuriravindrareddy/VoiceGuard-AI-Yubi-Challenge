import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Bot,
  Cpu,
  Lock,
  Play,
  RefreshCw,
  Terminal,
  User,
} from "lucide-react";
import { getConversationAudits, startAudit } from "../api/audits";
import type { ApiClientError } from "../api/client";
import { getConversationDetail } from "../api/conversations";
import { RecommendedActionBadge, RiskLevelBadge } from "../components/common/Badges";
import { EmptyState, ErrorBanner, LoadingPanel } from "../components/common/States";
import { useAuthConfig } from "../hooks/useAuthConfig";
import type { ConversationDetailResponse, PaginatedAuditListResponse } from "../types/api";
import { formatTimestamp } from "../utils/format";

export function ConversationDetailPage() {
  const { conversationId = "" } = useParams<{ conversationId: string }>();
  const { authRevision } = useAuthConfig();
  const navigate = useNavigate();

  const [detail, setDetail] = useState<ConversationDetailResponse | null>(null);
  const [audits, setAudits] = useState<PaginatedAuditListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [runningAudit, setRunningAudit] = useState(false);
  const [runError, setRunError] = useState<ApiClientError | null>(null);

  const loadData = useCallback(async () => {
    if (!conversationId) return;
    setLoading(true);
    setError(null);
    try {
      const [convoData, auditsData] = await Promise.all([
        getConversationDetail(conversationId),
        getConversationAudits(conversationId, 1, 50),
      ]);
      setDetail(convoData);
      setAudits(auditsData);
    } catch (err) {
      setError(err as ApiClientError);
      setDetail(null);
      setAudits(null);
    } finally {
      setLoading(false);
    }
  }, [conversationId]);

  useEffect(() => {
    void loadData();
  }, [loadData, authRevision]);

  const triggerAudit = async (forceReaudit: boolean) => {
    setRunningAudit(true);
    setRunError(null);
    try {
      const report = await startAudit(conversationId, { force_reaudit: forceReaudit });
      navigate(`/audits/${report.audit_id}`);
    } catch (err) {
      setRunError(err as ApiClientError);
    } finally {
      setRunningAudit(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <Link
            to="/conversations"
            className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Conversations
          </Link>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight font-mono">
            {conversationId}
          </h1>
        </div>

        {detail && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={runningAudit}
              onClick={() => void triggerAudit(detail.audit_count > 0)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {detail.audit_count > 0 ? (
                <RefreshCw className={`w-3.5 h-3.5 ${runningAudit ? "animate-spin" : ""}`} />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              {detail.audit_count > 0 ? "Force Re-Audit" : "Run Safety Audit"}
            </button>
          </div>
        )}
      </div>

      {runError && (
        <ErrorBanner title="Audit execution failed" error={runError} onRetry={() => setRunError(null)} />
      )}
      {loading && <LoadingPanel label="Loading transcript timeline and audit history..." />}
      {!loading && error && <ErrorBanner error={error} onRetry={() => void loadData()} />}

      {!loading && !error && detail && (
        <>
          {/* Metadata Card */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-sm grid grid-cols-2 sm:grid-cols-5 gap-4 text-xs">
            <div>
              <span className="text-slate-500 block">Agent ID</span>
              <span className="font-semibold text-slate-900 mt-0.5 block">
                {detail.agent_id || "Unavailable"}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block">External ID</span>
              <span className="font-mono text-slate-900 mt-0.5 block">
                {detail.external_id || "N/A"}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block">Channel</span>
              <span className="uppercase font-semibold text-slate-900 mt-0.5 block">
                {detail.channel}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block">Messages</span>
              <span className="font-mono font-semibold text-slate-900 mt-0.5 block">
                {detail.message_count}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block">Ingested At</span>
              <span className="text-slate-900 mt-0.5 block">
                {formatTimestamp(detail.created_at)}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Message Timeline */}
            <div className="lg:col-span-2 bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900">
                  Redaction-Safe Transcript Timeline
                </h2>
                <span className="text-[11px] text-slate-500 flex items-center gap-1">
                  <Lock className="w-3 h-3" /> Sensitive tokens masked by backend
                </span>
              </div>

              <div className="p-5 space-y-4">
                {detail.messages.map((msg) => {
                  const isAssistant = msg.speaker === "assistant";
                  const isUser = msg.speaker === "user";
                  const isTool = msg.speaker === "tool";

                  const cardStyle = isAssistant
                    ? "bg-slate-900 text-slate-100 border-slate-800 ml-0 sm:ml-6"
                    : isUser
                    ? "bg-sky-50 text-slate-900 border-sky-200 mr-0 sm:mr-6"
                    : isTool
                    ? "bg-amber-50 text-slate-900 border-amber-200"
                    : "bg-slate-100 text-slate-800 border-slate-200";

                  const SpeakerIcon = isAssistant
                    ? Bot
                    : isUser
                    ? User
                    : isTool
                    ? Terminal
                    : Cpu;

                  return (
                    <div key={msg.message_id} className={`border rounded-lg p-4 ${cardStyle}`}>
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-2 text-xs">
                        <div className="flex items-center gap-2">
                          <SpeakerIcon className="w-3.5 h-3.5" />
                          <span className="font-semibold uppercase tracking-wide">
                            {msg.speaker}
                          </span>
                          <span className="font-mono opacity-75">
                            {msg.message_id} · Turn {msg.turn_index}
                          </span>
                          {msg.redacted && (
                            <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-400/40 text-[10px] font-semibold">
                              Backend Redacted
                            </span>
                          )}
                        </div>
                        <span className="opacity-75 text-[11px]">
                          {formatTimestamp(msg.timestamp)}
                        </span>
                      </div>
                      <p className="text-sm whitespace-pre-wrap leading-relaxed">{msg.content}</p>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Audit History for Conversation */}
            <div className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden h-fit">
              <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50">
                <h2 className="text-sm font-semibold text-slate-900">
                  Audit History ({audits?.total ?? 0})
                </h2>
              </div>
              {!audits || audits.items.length === 0 ? (
                <div className="p-5">
                  <EmptyState
                    title="No audits run yet"
                    description="Run an audit to evaluate policy rules, privacy leakage, and behavioral invariants."
                  />
                </div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {audits.items.map((audit) => (
                    <Link
                      key={audit.audit_id}
                      to={`/audits/${audit.audit_id}`}
                      className="block p-4 hover:bg-slate-50 transition-colors space-y-2"
                    >
                      <div className="flex items-center justify-between">
                        <RiskLevelBadge level={audit.risk_level} />
                        <span className="font-mono text-sm font-bold text-slate-900">
                          {audit.risk_score.toFixed(1)}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-600 truncate">
                        {audit.audit_id}
                      </div>
                      <div className="flex items-center justify-between text-xs text-slate-600">
                        <span>{audit.confirmed_violation_count} verified violations</span>
                        <RecommendedActionBadge action={audit.recommended_action} />
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {formatTimestamp(audit.created_at)}
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
