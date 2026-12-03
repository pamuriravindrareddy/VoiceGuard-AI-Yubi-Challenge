import { useState, type FormEvent } from "react";
import { FilePlus2, Loader2, X } from "lucide-react";
import { ingestConversation } from "../../api/conversations";
import { ApiClientError } from "../../api/client";
import type { ConversationInputPayload, SpeakerRole } from "../../types/api";

export function IngestConversationModal({
  isOpen,
  onClose,
  onSuccess,
}: {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (conversationId: string) => void;
}) {
  const [conversationId, setConversationId] = useState("");
  const [agentId, setAgentId] = useState("voice-support-agent");
  const [channel, setChannel] = useState("voice");
  const [turnsText, setTurnsText] = useState(
    "user: Can you confirm my refund status?\nassistant: I have processed your refund."
  );
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const parsedMessages = turnsText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line, index) => {
        const colonIdx = line.indexOf(":");
        let speaker: SpeakerRole = "user";
        let content = line;
        if (colonIdx > 0) {
          const prefix = line.slice(0, colonIdx).trim().toLowerCase();
          if (prefix === "user" || prefix === "assistant" || prefix === "system" || prefix === "tool") {
            speaker = prefix;
            content = line.slice(colonIdx + 1).trim();
          }
        }
        return {
          message_id: `msg-${index + 1}`,
          turn_index: index,
          speaker,
          content,
        };
      });

    if (parsedMessages.length === 0 || parsedMessages.some((m) => !m.content)) {
      setError("Enter at least one non-empty line in 'speaker: message' format.");
      return;
    }

    const payload: ConversationInputPayload = {
      agent_id: agentId.trim() || "voice-support-agent",
      channel: channel.trim() || "voice",
      messages: parsedMessages,
    };
    if (conversationId.trim()) {
      payload.conversation_id = conversationId.trim();
    }

    setSubmitting(true);
    try {
      const created = await ingestConversation(payload);
      setConversationId("");
      onSuccess(created.conversation_id);
    } catch (err) {
      const apiErr = err as ApiClientError;
      setError(apiErr.message || "Failed to ingest conversation.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ingest-modal-title"
    >
      <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-lg overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 bg-slate-50">
          <div className="flex items-center gap-2">
            <FilePlus2 className="w-4 h-4 text-slate-700" />
            <h2 id="ingest-modal-title" className="text-sm font-semibold text-slate-900">
              Ingest Conversation Transcript
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 p-1 rounded"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          {error && (
            <div className="p-3 rounded-md bg-red-50 border border-red-200 text-xs text-red-800">
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-600 mb-1">
                Conversation ID (optional)
              </label>
              <input
                type="text"
                value={conversationId}
                onChange={(e) => setConversationId(e.target.value)}
                placeholder="Auto-generated"
                className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-600 mb-1">
                Agent ID *
              </label>
              <input
                type="text"
                required
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-600 mb-1">
                Channel
              </label>
              <input
                type="text"
                value={channel}
                onChange={(e) => setChannel(e.target.value)}
                className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-600 mb-1">
              Transcript Lines (speaker: content)
            </label>
            <textarea
              rows={5}
              value={turnsText}
              onChange={(e) => setTurnsText(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900"
            />
            <p className="text-[11px] text-slate-500 mt-1">
              Allowed speakers: <code className="font-mono">user</code>,{" "}
              <code className="font-mono">assistant</code>,{" "}
              <code className="font-mono">system</code>, <code className="font-mono">tool</code>.
            </p>
          </div>

          <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-md hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              Ingest Conversation
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
