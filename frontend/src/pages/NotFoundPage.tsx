import { Link } from "react-router-dom";
import { ShieldAlert } from "lucide-react";

export function NotFoundPage() {
  return (
    <div className="flex flex-col items-center justify-center py-20 px-4 text-center">
      <div className="w-12 h-12 rounded-full bg-slate-200 flex items-center justify-center mb-4">
        <ShieldAlert className="w-6 h-6 text-slate-700" />
      </div>
      <h1 className="text-2xl font-bold text-slate-900">Page Not Found</h1>
      <p className="text-sm text-slate-600 mt-1 max-w-md">
        The requested audit route does not exist in VoiceGuard-AI.
      </p>
      <Link
        to="/"
        className="mt-5 px-4 py-2 rounded-md text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800"
      >
        Return to Dashboard
      </Link>
    </div>
  );
}
