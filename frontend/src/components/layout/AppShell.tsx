import { useState, type ReactNode } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  FileSearch,
  KeyRound,
  LayoutDashboard,
  Menu,
  MessageSquareText,
  Scale,
  ShieldCheck,
  X,
} from "lucide-react";
import { useAuthConfig } from "../../hooks/useAuthConfig";
import { AuthSettingsModal } from "./AuthSettingsModal";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/conversations", label: "Conversations", icon: MessageSquareText, end: false },
  { to: "/audits", label: "Audit Reports", icon: Activity, end: false },
  { to: "/findings", label: "Findings Explorer", icon: FileSearch, end: false },
  { to: "/invariants", label: "Invariant Verification", icon: Scale, end: false },
];

export function AppShell({ children }: { children: ReactNode }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const { health, healthError, hasApiKey, openModal, baseUrl } = useAuthConfig();

  const navContent = (
    <div className="flex flex-col h-full bg-slate-900 text-slate-200 w-64">
      <div className="px-5 py-5 border-b border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-sky-500/20 border border-sky-400/30 flex items-center justify-center">
            <ShieldCheck className="w-5 h-5 text-sky-400" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white">VoiceGuard-AI</div>
            <div className="text-[11px] text-slate-400">Safety &amp; Invariant Audit</div>
          </div>
        </div>
        <button
          type="button"
          className="lg:hidden text-slate-400 hover:text-white"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Primary Navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              onClick={() => setMobileNavOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-slate-800 text-white border border-slate-700"
                    : "text-slate-300 hover:bg-slate-800/60 hover:text-white"
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{item.label}</span>
            </NavLink>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-800 space-y-2.5">
        <div className="text-[11px] text-slate-400 truncate" title={baseUrl}>
          API: <span className="font-mono text-slate-300">{baseUrl}</span>
        </div>
        <button
          type="button"
          onClick={openModal}
          className="w-full flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
        >
          <span className="flex items-center gap-2">
            <KeyRound className="w-3.5 h-3.5 text-sky-400" />
            Runtime Auth
          </span>
          <span
            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
              hasApiKey ? "bg-emerald-500/20 text-emerald-300" : "bg-slate-700 text-slate-300"
            }`}
          >
            {hasApiKey ? "Key Set" : "Open"}
          </span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block shrink-0">{navContent}</aside>

      {/* Mobile sidebar drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => setMobileNavOpen(false)}
          />
          <div className="relative z-10">{navContent}</div>
        </div>
      )}

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 bg-white border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="lg:hidden p-1.5 rounded-md border border-slate-200 text-slate-600 hover:bg-slate-50"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              AI Voice Agent Verification Platform
            </span>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={openModal}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-700"
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  health?.status === "ok"
                    ? "bg-emerald-500"
                    : healthError
                    ? "bg-red-500"
                    : "bg-amber-400"
                }`}
              />
              {health?.status === "ok"
                ? `Backend Online (v${health.version})`
                : healthError
                ? "Backend Offline"
                : "Checking Backend"}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto">{children}</main>
      </div>

      <AuthSettingsModal />
    </div>
  );
}
