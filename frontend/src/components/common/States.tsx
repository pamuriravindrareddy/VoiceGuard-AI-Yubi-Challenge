import { AlertCircle, ChevronLeft, ChevronRight, Inbox, KeyRound, Loader2, RefreshCw } from "lucide-react";
import type { ReactNode } from "react";
import { ApiClientError } from "../../api/client";
import { useAuthConfig } from "../../hooks/useAuthConfig";

export function LoadingPanel({ label = "Loading audit data..." }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center py-14 px-6 bg-white border border-slate-200 rounded-lg text-slate-600">
      <Loader2 className="w-6 h-6 animate-spin text-slate-700 mb-3" />
      <p className="text-sm font-medium">{label}</p>
    </div>
  );
}

export function ErrorBanner({
  error,
  onRetry,
  title = "Unable to load data from backend",
}: {
  error: ApiClientError | Error | string;
  onRetry?: () => void;
  title?: string;
}) {
  const { openModal } = useAuthConfig();
  const isApiErr = error instanceof ApiClientError;
  const message =
    typeof error === "string"
      ? error
      : error instanceof Error
      ? error.message
      : "Unexpected error.";

  return (
    <div
      role="alert"
      className="bg-red-50 border border-red-200 rounded-lg p-4 text-red-900 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
    >
      <div className="flex items-start gap-3">
        <AlertCircle className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
        <div>
          <p className="text-sm font-semibold">
            {title}
            {isApiErr && error.status ? ` (HTTP ${error.status})` : ""}
          </p>
          <p className="text-sm text-red-800 mt-0.5">{message}</p>
        </div>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        {isApiErr && error.status === 401 && (
          <button
            type="button"
            onClick={openModal}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-white border border-red-300 text-red-800 hover:bg-red-100"
          >
            <KeyRound className="w-3.5 h-3.5" />
            Configure API Key
          </button>
        )}
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-red-700 text-white hover:bg-red-800"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Retry
          </button>
        )}
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-12 px-6 bg-white border border-slate-200 rounded-lg">
      <div className="w-10 h-10 rounded-full bg-slate-100 flex items-center justify-center mb-3">
        <Inbox className="w-5 h-5 text-slate-500" />
      </div>
      <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
      <p className="text-sm text-slate-500 max-w-md mt-1">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function PaginationControls({
  page,
  totalPages,
  total,
  pageSize,
  onPageChange,
}: {
  page: number;
  totalPages: number;
  total: number;
  pageSize: number;
  onPageChange: (nextPage: number) => void;
}) {
  if (total === 0) return null;
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(total, page * pageSize);
  const safeTotalPages = Math.max(1, totalPages);

  return (
    <div className="flex items-center justify-between px-4 py-3 bg-white border-t border-slate-200 text-xs text-slate-600">
      <span>
        Showing <span className="font-semibold text-slate-900">{start}</span>–
        <span className="font-semibold text-slate-900">{end}</span> of{" "}
        <span className="font-semibold text-slate-900">{total}</span>
      </span>
      <div className="flex items-center gap-2">
        <button
          type="button"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
          Prev
        </button>
        <span className="font-medium text-slate-700">
          Page {page} of {safeTotalPages}
        </span>
        <button
          type="button"
          disabled={page >= safeTotalPages}
          onClick={() => onPageChange(page + 1)}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          Next
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
