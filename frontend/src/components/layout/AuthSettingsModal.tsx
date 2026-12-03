import { useEffect, useState, type FormEvent } from "react";
import { KeyRound, Server, X } from "lucide-react";
import { DEFAULT_API_BASE_URL } from "../../api/client";
import { useAuthConfig } from "../../hooks/useAuthConfig";

export function AuthSettingsModal() {
  const { baseUrl, hasApiKey, maskedApiKey, isModalOpen, closeModal, saveConfig, clearApiKey } =
    useAuthConfig();

  const [urlInput, setUrlInput] = useState(baseUrl);
  const [keyInput, setKeyInput] = useState("");

  useEffect(() => {
    if (isModalOpen) {
      setUrlInput(baseUrl);
      setKeyInput("");
    }
  }, [isModalOpen, baseUrl]);

  if (!isModalOpen) return null;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    saveConfig(urlInput.trim() || DEFAULT_API_BASE_URL, keyInput.trim());
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-settings-title"
    >
      <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-md overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 bg-slate-50">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-slate-700" />
            <h2 id="auth-settings-title" className="text-sm font-semibold text-slate-900">
              Runtime Backend &amp; API Key Settings
            </h2>
          </div>
          <button
            type="button"
            onClick={closeModal}
            className="text-slate-400 hover:text-slate-600 p-1 rounded"
            aria-label="Close settings"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          <div>
            <label
              htmlFor="vg-base-url"
              className="block text-xs font-semibold uppercase tracking-wide text-slate-600 mb-1.5"
            >
              Backend API Base URL
            </label>
            <div className="relative">
              <Server className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                id="vg-base-url"
                type="url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder={DEFAULT_API_BASE_URL}
                className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900"
              />
            </div>
            <p className="text-xs text-slate-500 mt-1">
              Defaults to <code className="font-mono">VITE_API_BASE_URL</code> ({DEFAULT_API_BASE_URL}).
            </p>
          </div>

          <div>
            <label
              htmlFor="vg-api-key"
              className="block text-xs font-semibold uppercase tracking-wide text-slate-600 mb-1.5"
            >
              X-API-Key Header (Session Only)
            </label>
            <input
              id="vg-api-key"
              type="password"
              autoComplete="off"
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
              placeholder={hasApiKey ? `Configured (${maskedApiKey})` : "Leave empty if open local dev"}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900"
            />
            <p className="text-xs text-slate-500 mt-1">
              Stored only in browser <code className="font-mono">sessionStorage</code> for this tab;
              never hardcoded or committed.
            </p>
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-slate-200">
            {hasApiKey ? (
              <button
                type="button"
                onClick={clearApiKey}
                className="text-xs font-medium text-red-700 hover:text-red-800"
              >
                Clear API Key
              </button>
            ) : (
              <span />
            )}
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={closeModal}
                className="px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-md hover:bg-slate-800"
              >
                Save &amp; Reconnect
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
