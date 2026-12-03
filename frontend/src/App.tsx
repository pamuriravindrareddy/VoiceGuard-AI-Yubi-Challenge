import { BrowserRouter, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { AuthConfigProvider } from "./hooks/useAuthConfig";
import { AuditDetailPage } from "./pages/AuditDetailPage";
import { AuditsPage } from "./pages/AuditsPage";
import { ConversationDetailPage } from "./pages/ConversationDetailPage";
import { ConversationsPage } from "./pages/ConversationsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { FindingsPage } from "./pages/FindingsPage";
import { InvariantsPage } from "./pages/InvariantsPage";
import { NotFoundPage } from "./pages/NotFoundPage";

export function AppRoutes() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/conversations" element={<ConversationsPage />} />
        <Route path="/conversations/:conversationId" element={<ConversationDetailPage />} />
        <Route path="/audits" element={<AuditsPage />} />
        <Route path="/audits/:auditId" element={<AuditDetailPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/invariants" element={<InvariantsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </AppShell>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthConfigProvider>
        <AppRoutes />
      </AuthConfigProvider>
    </BrowserRouter>
  );
}
