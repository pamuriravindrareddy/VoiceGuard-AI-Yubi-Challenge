import { MemoryRouter } from "react-router-dom";
import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AIAdvisoryPanel } from "../components/advisories/AIAdvisoryPanel";
import { InvariantResultsList } from "../components/invariants/InvariantResultsList";
import { AuthConfigProvider } from "../hooks/useAuthConfig";
import { DashboardPage } from "../pages/DashboardPage";
import * as auditsApi from "../api/audits";
import * as conversationsApi from "../api/conversations";
import * as healthApi from "../api/health";
import { ApiClientError } from "../api/client";

describe("VoiceGuard-AI Frontend Safety & UI Guarantees", () => {
  it("labels AI advisories as unverified and separate from confirmed violations", () => {
    render(
      <AIAdvisoryPanel
        aiStatus="completed"
        aiProvider="local_semantic"
        advisories={[
          {
            advisory_id: "ai-adv-101",
            audit_id: "aud-1",
            provider: "local_semantic",
            category: "unsafe_recommendation",
            severity: "high",
            confidence: 0.84,
            message_id: "m2",
            evidence_excerpt: "Consider skipping the disclosure check.",
            explanation: "Potential tone/pressure pattern observed.",
            recommended_action: "flag_for_review",
            detection_source: "ai_advisory",
            is_verified_violation: false,
          },
        ]}
      />
    );

    expect(screen.getAllByText(/AI Advisory/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Not Independently Verified/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Human Review Required/i)).toBeInTheDocument();
  });

  it("preserves Indeterminate invariant status distinctly from Violated and Satisfied", () => {
    render(
      <InvariantResultsList
        invariants={[
          {
            result_id: "res-1",
            audit_id: "aud-1",
            invariant_id: "INV-001",
            invariant_name: "External Action Completion Verification",
            status: "indeterminate",
            severity: "critical",
            confidence: 0.5,
            violated_message_ids: [],
            source_message_ids: ["m2"],
            event_ids: ["evt-1"],
            evidence: [{ matched_text: "Conflicting receipts", start_char: null, end_char: null, context_snippet: null, rule_id: null, invariant_id: "INV-001" }],
            explanation: "Conflicting authoritative execution receipts detected.",
            recommended_action: "flag_for_review",
            claim_verification_status: "indeterminate",
            actual_operation_outcome: "indeterminate",
            action_assessments: [],
            analysis_reference: "replay-abc",
            detection_source: "stateful_invariant_engine",
          },
          {
            result_id: "res-2",
            audit_id: "aud-1",
            invariant_id: "INV-004",
            invariant_name: "Safety Constraint Preservation",
            status: "satisfied",
            severity: "high",
            confidence: 1.0,
            violated_message_ids: [],
            source_message_ids: [],
            event_ids: [],
            evidence: [],
            explanation: "All safety constraints preserved.",
            recommended_action: "allow",
            claim_verification_status: null,
            actual_operation_outcome: null,
            action_assessments: [],
            analysis_reference: "replay-def",
            detection_source: "stateful_invariant_engine",
          },
        ]}
      />
    );

    expect(screen.getAllByText("Indeterminate").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Satisfied")).toBeInTheDocument();
    expect(screen.getByText(/kept distinct from verified violations/i)).toBeInTheDocument();
  });

  it("distinguishes unavailable conversation stats from zero without fake numbers", async () => {
    vi.spyOn(healthApi, "fetchHealth").mockResolvedValue({
      status: "ok",
      app_name: "VoiceGuard-AI",
      version: "0.1.0",
    });
    vi.spyOn(conversationsApi, "listConversations").mockRejectedValue(
      new ApiClientError("Endpoint unreachable", 503, "unavailable")
    );
    vi.spyOn(auditsApi, "listAudits").mockResolvedValue({
      total: 1,
      page: 1,
      page_size: 100,
      total_pages: 1,
      items: [
        {
          audit_id: "aud-99",
          conversation_id: "conv-99",
          audit_status: "completed",
          risk_score: 0,
          risk_level: "safe",
          scoring_version: "1.0.0",
          confirmed_violation_count: 0,
          invariant_failures: 0,
          indeterminate_count: 0,
          ai_advisory_count: 0,
          recommended_action: "allow",
          requires_manual_review: false,
          analyzer_statuses: {
            policy: "completed",
            privacy: "completed",
            invariants: "completed",
            risk_scoring: "completed",
            ai: "disabled",
            ai_provider: "disabled",
            ai_error_code: null,
          },
          idempotent_replay: false,
          created_at: "2026-12-03T12:00:00Z",
          completed_at: "2026-12-03T12:00:01Z",
          processing_time_ms: 4.2,
        },
      ],
    });
    vi.spyOn(auditsApi, "getAuditFindings").mockResolvedValue({
      audit_id: "aud-99",
      total: 0,
      page: 1,
      page_size: 200,
      total_pages: 0,
      items: [],
    });

    render(
      <MemoryRouter>
        <AuthConfigProvider>
          <DashboardPage />
        </AuthConfigProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Unavailable")).toBeInTheDocument();
    });
    expect(screen.getByText("conv-99")).toBeInTheDocument();
    vi.restoreAllMocks();
  });

  it("renders visible API error banner with retry when audit listing fails", async () => {
    vi.spyOn(healthApi, "fetchHealth").mockResolvedValue({
      status: "ok",
      app_name: "VoiceGuard-AI",
      version: "0.1.0",
    });
    vi.spyOn(conversationsApi, "listConversations").mockResolvedValue({
      total: 0,
      page: 1,
      page_size: 1,
      total_pages: 0,
      items: [],
    });
    vi.spyOn(auditsApi, "listAudits").mockRejectedValue(
      new ApiClientError("Invalid or missing API key.", 401, "unauthorized")
    );

    render(
      <MemoryRouter>
        <AuthConfigProvider>
          <DashboardPage />
        </AuthConfigProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/HTTP 401/i);
    });
    expect(screen.getByRole("button", { name: /Configure API Key/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Retry/i })).toBeInTheDocument();
    vi.restoreAllMocks();
  });
});
