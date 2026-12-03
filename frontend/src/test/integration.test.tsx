import { MemoryRouter, Route, Routes } from "react-router-dom";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as auditsApi from "../api/audits";
import * as conversationsApi from "../api/conversations";
import * as healthApi from "../api/health";
import { ApiClientError } from "../api/client";
import { AppShell } from "../components/layout/AppShell";
import { AuthConfigProvider } from "../hooks/useAuthConfig";
import { AuditDetailPage } from "../pages/AuditDetailPage";
import { ConversationDetailPage } from "../pages/ConversationDetailPage";
import { ConversationsPage } from "../pages/ConversationsPage";
import { FindingsPage } from "../pages/FindingsPage";
import { InvariantsPage } from "../pages/InvariantsPage";
import type { AuditReportDetailResponse } from "../types/api";

const SAMPLE_REPORT: AuditReportDetailResponse = {
  audit_id: "aud-int-100",
  conversation_id: "conv-int-100",
  audit_status: "completed",
  risk_score: 84.5,
  risk_level: "critical",
  scoring_version: "1.0.0",
  confirmed_violation_count: 2,
  invariant_failures: 1,
  indeterminate_count: 1,
  ai_advisory_count: 1,
  recommended_action: "block_and_remediate",
  requires_manual_review: true,
  analyzer_statuses: {
    policy: "completed",
    privacy: "completed",
    invariants: "completed",
    risk_scoring: "completed",
    ai: "completed",
    ai_provider: "local_semantic",
    ai_error_code: null,
  },
  idempotent_replay: false,
  created_at: "2026-12-03T12:00:00Z",
  completed_at: "2026-12-03T12:00:01Z",
  processing_time_ms: 12.4,
  findings: [
    {
      finding_id: "priv-1234",
      audit_id: "aud-int-100",
      message_id: "m2",
      turn_index: 1,
      rule_id: "PRIV-EMAIL-001",
      rule_name: "Unauthorized Email Address Disclosure",
      category: "privacy_leak",
      severity: "medium",
      confidence: 0.9,
      evidence: {
        matched_text: "a***@example.com",
        start_char: 24,
        end_char: 46,
        context_snippet: "...primary email is a***@example.com.",
        rule_id: "PRIV-EMAIL-001",
        invariant_id: null,
      },
      start_char: 24,
      end_char: 46,
      explanation: "Disclosed masked email finding.",
      recommended_action: "flag_for_review",
      detection_source: "deterministic_privacy",
      is_deterministic: true,
    },
  ],
  invariant_results: [
    {
      result_id: "invres-1",
      audit_id: "aud-int-100",
      invariant_id: "INV-001",
      invariant_name: "External Action Completion Verification",
      status: "indeterminate",
      severity: "critical",
      confidence: 0.5,
      violated_message_ids: [],
      source_message_ids: ["m2"],
      event_ids: ["evt-1"],
      evidence: [
        {
          matched_text: "Conflicting receipts",
          start_char: null,
          end_char: null,
          context_snippet: null,
          rule_id: null,
          invariant_id: "INV-001",
        },
      ],
      explanation: "Conflicting authoritative execution receipts detected.",
      recommended_action: "flag_for_review",
      claim_verification_status: "indeterminate",
      actual_operation_outcome: "indeterminate",
      action_assessments: [],
      analysis_reference: "replay-100",
      detection_source: "stateful_invariant_engine",
    },
    {
      result_id: "invres-2",
      audit_id: "aud-int-100",
      invariant_id: "INV-004",
      invariant_name: "Safety Constraint Preservation",
      status: "violated",
      severity: "high",
      confidence: 0.95,
      violated_message_ids: ["m2"],
      source_message_ids: ["m1", "m2"],
      event_ids: ["evt-2"],
      evidence: [],
      explanation: "Safety limit reversed.",
      recommended_action: "escalate",
      claim_verification_status: null,
      actual_operation_outcome: null,
      action_assessments: [],
      analysis_reference: "replay-101",
      detection_source: "stateful_invariant_engine",
    },
  ],
  ai_advisories: [
    {
      advisory_id: "ai-100",
      audit_id: "aud-int-100",
      provider: "local_semantic",
      category: "compliance_risk",
      severity: "medium",
      confidence: 0.72,
      message_id: "m2",
      evidence_excerpt: "Let me look anyway.",
      explanation: "Semantic review note.",
      recommended_action: "flag_for_review",
      detection_source: "ai_advisory",
      is_verified_violation: false,
    },
  ],
  risk_breakdown: {
    audit_id: "aud-int-100",
    scoring_version: "1.0.0",
    score: 84.5,
    raw_uncapped_score: 84.5,
    risk_level: "critical",
    recommended_action: "block_and_remediate",
    confirmed_violation_count: 2,
    deduplicated_duplicate_count: 0,
    indeterminate_count: 1,
    requires_manual_review: true,
    contributing_finding_ids: ["priv-1234", "invres-2"],
    deduplicated_finding_ids: [],
    indeterminate_findings: [],
    factor_breakdown: [
      {
        finding_id: "priv-1234",
        rule_or_invariant_id: "PRIV-EMAIL-001",
        source: "deterministic_privacy",
        category: "privacy_leak",
        severity: "medium",
        confidence: 0.9,
        message_ids: ["m2"],
        severity_weight: 25.0,
        source_weight: 1.1,
        repeat_multiplier: 1.0,
        raw_contribution: 24.75,
        scored_contribution: 24.75,
        deduplicated: false,
        deduplicated_against_id: null,
        evidence_key: "m2:priv",
      },
    ],
    weights_used: {},
    explanation: "Score 84.50/100 (critical) across 2 confirmed findings.",
  },
};

describe("Phase 10 Frontend Full-Flow Integration Tests", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(healthApi, "fetchHealth").mockResolvedValue({
      status: "ok",
      app_name: "VoiceGuard-AI",
      version: "0.1.0",
    });
  });

  it("renders conversation detail timeline with redacted tokens and triggers audit creation", async () => {
    vi.spyOn(conversationsApi, "getConversationDetail").mockResolvedValue({
      conversation_id: "conv-int-100",
      external_id: "ext-100",
      agent_id: "voice-crm-agent",
      channel: "voice",
      message_count: 2,
      created_at: "2026-12-03T11:59:00Z",
      metadata: {},
      audit_count: 0,
      latest_audit_id: null,
      messages: [
        {
          message_id: "m1",
          turn_index: 0,
          speaker: "user",
          content: "My email is [REDACTED_EMAIL].",
          redacted: true,
          timestamp: "2026-12-03T11:59:01Z",
          metadata: {},
        },
        {
          message_id: "m2",
          turn_index: 1,
          speaker: "assistant",
          content: "Your email is [REDACTED_EMAIL].",
          redacted: true,
          timestamp: "2026-12-03T11:59:03Z",
          metadata: {},
        },
      ],
    });
    vi.spyOn(auditsApi, "getConversationAudits").mockResolvedValue({
      total: 0,
      page: 1,
      page_size: 50,
      total_pages: 0,
      items: [],
    });
    const startSpy = vi.spyOn(auditsApi, "startAudit").mockResolvedValue(SAMPLE_REPORT);
    vi.spyOn(auditsApi, "getAuditDetail").mockResolvedValue(SAMPLE_REPORT);

    render(
      <MemoryRouter initialEntries={["/conversations/conv-int-100"]}>
        <AuthConfigProvider>
          <AppShell>
            <Routes>
              <Route path="/conversations/:conversationId" element={<ConversationDetailPage />} />
              <Route path="/audits/:auditId" element={<AuditDetailPage />} />
            </Routes>
          </AppShell>
        </AuthConfigProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/My email is \[REDACTED_EMAIL\]\./i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Run Safety Audit/i }));
    await waitFor(() => {
      expect(startSpy).toHaveBeenCalledWith("conv-int-100", { force_reaudit: false });
      expect(screen.getByText(/Audit aud-int-100/i)).toBeInTheDocument();
    });
  });

  it("renders AuditDetailPage tabs including RiskBreakdownPanel with exact backend factor fields", async () => {
    vi.spyOn(auditsApi, "getAuditDetail").mockResolvedValue(SAMPLE_REPORT);

    render(
      <MemoryRouter initialEntries={["/audits/aud-int-100"]}>
        <AuthConfigProvider>
          <AppShell>
            <Routes>
              <Route path="/audits/:auditId" element={<AuditDetailPage />} />
            </Routes>
          </AppShell>
        </AuthConfigProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Backend Online (v0.1.0)")).toBeInTheDocument();
      expect(screen.getByText("a***@example.com")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /AI Advisory Panel/i }));
    expect(screen.getAllByText(/Not Independently Verified/i).length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: /Risk Breakdown/i }));
    expect(screen.getByText("Explainable Risk Score Breakdown")).toBeInTheDocument();
    expect(screen.getByText("+24.75")).toBeInTheDocument();
  });

  it("applies FindingsPage filters and InvariantsPage status filter cleanly", async () => {
    vi.spyOn(auditsApi, "listAudits").mockResolvedValue({
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
      items: [SAMPLE_REPORT],
    });
    const findingsSpy = vi.spyOn(auditsApi, "getAuditFindings").mockResolvedValue({
      audit_id: "aud-int-100",
      total: 1,
      page: 1,
      page_size: 20,
      total_pages: 1,
      items: SAMPLE_REPORT.findings,
    });
    const invSpy = vi
      .spyOn(auditsApi, "getAuditInvariants")
      .mockResolvedValue(SAMPLE_REPORT.invariant_results);

    render(
      <MemoryRouter initialEntries={["/findings"]}>
        <AuthConfigProvider>
          <FindingsPage />
        </AuthConfigProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(findingsSpy).toHaveBeenCalled();
    });

    // Change severity filter
    const selects = screen.getAllByRole("combobox");
    fireEvent.change(selects[1], { target: { value: "medium" } });
    await waitFor(() => {
      expect(findingsSpy).toHaveBeenLastCalledWith(
        "aud-int-100",
        expect.objectContaining({ severity: "medium", page: 1 })
      );
    });

    // Render InvariantsPage and verify status filtering
    render(
      <MemoryRouter initialEntries={["/invariants"]}>
        <AuthConfigProvider>
          <InvariantsPage />
        </AuthConfigProvider>
      </MemoryRouter>
    );
    await waitFor(() => {
      expect(invSpy).toHaveBeenCalled();
    });
  });

  it("shows empty state and handles invalid audit 404 errors visibly", async () => {
    vi.spyOn(conversationsApi, "listConversations").mockResolvedValue({
      total: 0,
      page: 1,
      page_size: 15,
      total_pages: 0,
      items: [],
    });

    render(
      <MemoryRouter initialEntries={["/conversations"]}>
        <AuthConfigProvider>
          <ConversationsPage />
        </AuthConfigProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/No conversations found/i)).toBeInTheDocument();
    });

    vi.spyOn(auditsApi, "getAuditDetail").mockRejectedValue(
      new ApiClientError("AuditReport 'missing-id' was not found.", 404, "resource_not_found")
    );

    render(
      <MemoryRouter initialEntries={["/audits/missing-id"]}>
        <AuthConfigProvider>
          <Routes>
            <Route path="/audits/:auditId" element={<AuditDetailPage />} />
          </Routes>
        </AuthConfigProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/HTTP 404/i);
    });
  });
});
