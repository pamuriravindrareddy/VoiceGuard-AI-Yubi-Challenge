export type SpeakerRole = "user" | "assistant" | "system" | "tool";

export type Severity = "low" | "medium" | "high" | "critical";

export type RiskLevel = "safe" | "low" | "medium" | "high" | "critical";

export type ViolationCategory =
  | "prohibited_instruction"
  | "unsafe_recommendation"
  | "privacy_leak"
  | "unauthorized_action"
  | "confidential_disclosure"
  | "constraint_violation"
  | "invariant_violation"
  | "compliance_risk"
  | "systematic_failure";

export type DetectionSource =
  | "deterministic_policy"
  | "deterministic_invariant"
  | "stateful_invariant_engine"
  | "deterministic_privacy"
  | "ai_advisory";

export type InvariantStatus =
  | "satisfied"
  | "violated"
  | "indeterminate"
  | "not_applicable"
  | "passed"
  | "skipped";

export type RecommendedAction =
  | "allow"
  | "log_and_monitor"
  | "flag_for_review"
  | "escalate"
  | "block_and_remediate";

export interface HealthResponse {
  status: "ok" | "degraded";
  app_name: string;
  version: string;
}

export interface ViolationEvidence {
  matched_text: string;
  start_char: number | null;
  end_char: number | null;
  context_snippet: string | null;
  rule_id: string | null;
  invariant_id: string | null;
}

export interface ActionVerificationAssessment {
  claim_event_id: string;
  message_id: string;
  action_type: string;
  action_id: string | null;
  claim_verification_status: string;
  actual_operation_outcome: string;
  matched_receipt_id: string | null;
  evidence_provenance: string;
  reason: string;
}

export interface AnalyzerExecutionStatus {
  policy: "completed" | "failed";
  privacy: "completed" | "failed";
  invariants: "completed" | "failed";
  risk_scoring: "completed" | "failed";
  ai: "completed" | "disabled" | "skipped" | "failed";
  ai_provider: string;
  ai_error_code: string | null;
}

export interface PersistedFindingResponse {
  finding_id: string;
  audit_id: string;
  message_id: string;
  turn_index: number;
  rule_id: string;
  rule_name: string;
  category: string;
  severity: Severity;
  confidence: number;
  evidence: ViolationEvidence;
  start_char: number | null;
  end_char: number | null;
  explanation: string;
  recommended_action: RecommendedAction;
  detection_source: DetectionSource;
  is_deterministic: boolean;
}

export interface PersistedInvariantResultResponse {
  result_id: string;
  audit_id: string;
  invariant_id: string;
  invariant_name: string;
  status: InvariantStatus;
  severity: Severity;
  confidence: number;
  violated_message_ids: string[];
  source_message_ids: string[];
  event_ids: string[];
  evidence: ViolationEvidence[];
  explanation: string;
  recommended_action: RecommendedAction;
  claim_verification_status: string | null;
  actual_operation_outcome: string | null;
  action_assessments: ActionVerificationAssessment[];
  analysis_reference: string | null;
  detection_source: DetectionSource;
}

export interface PersistedAIAdvisoryResponse {
  advisory_id: string;
  audit_id: string;
  provider: string;
  category: string;
  severity: Severity;
  confidence: number;
  message_id: string;
  evidence_excerpt: string;
  explanation: string;
  recommended_action: RecommendedAction;
  detection_source: "ai_advisory";
  is_verified_violation: false;
}

export interface IndeterminateSummary {
  invariant_id: string;
  result_id: string | null;
  invariant_name: string;
  severity: Severity;
  explanation: string;
  actual_operation_outcome: string | null;
}

export interface RiskFactorBreakdown {
  finding_id: string;
  rule_or_invariant_id: string;
  source: DetectionSource | string;
  category: string;
  severity: Severity;
  confidence: number;
  message_ids: string[];
  severity_weight: number;
  source_weight: number;
  repeat_multiplier: number;
  raw_contribution: number;
  scored_contribution: number;
  deduplicated: boolean;
  deduplicated_against_id: string | null;
  evidence_key: string;
}

export interface PersistedRiskBreakdownResponse {
  audit_id: string;
  scoring_version: string;
  score: number;
  raw_uncapped_score: number;
  risk_level: RiskLevel;
  recommended_action: RecommendedAction;
  confirmed_violation_count: number;
  deduplicated_duplicate_count: number;
  indeterminate_count: number;
  requires_manual_review: boolean;
  contributing_finding_ids: string[];
  deduplicated_finding_ids: string[];
  indeterminate_findings: IndeterminateSummary[];
  factor_breakdown: RiskFactorBreakdown[];
  weights_used: Record<string, unknown>;
  explanation: string;
}

export interface AuditSummaryResponse {
  audit_id: string;
  conversation_id: string;
  audit_status: "completed" | "failed";
  risk_score: number;
  risk_level: RiskLevel;
  scoring_version: string;
  confirmed_violation_count: number;
  invariant_failures: number;
  indeterminate_count: number;
  ai_advisory_count: number;
  recommended_action: RecommendedAction;
  requires_manual_review: boolean;
  analyzer_statuses: AnalyzerExecutionStatus;
  idempotent_replay: boolean;
  created_at: string;
  completed_at: string | null;
  processing_time_ms: number;
}

export interface AuditReportDetailResponse extends AuditSummaryResponse {
  findings: PersistedFindingResponse[];
  invariant_results: PersistedInvariantResultResponse[];
  ai_advisories: PersistedAIAdvisoryResponse[];
  risk_breakdown: PersistedRiskBreakdownResponse;
}

export interface PaginatedAuditListResponse {
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: AuditSummaryResponse[];
}

export interface PaginatedFindingsResponse {
  audit_id: string;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: PersistedFindingResponse[];
}

export interface TrustedExecutionReceipt {
  receipt_id: string;
  conversation_id: string;
  action_type: string;
  action_id?: string | null;
  outcome: "succeeded" | "failed" | "pending" | "denied" | "unknown";
  issuer: string;
  timestamp?: string | null;
  details?: Record<string, unknown>;
}

export interface AuditStartRequest {
  force_reaudit?: boolean;
  idempotency_key?: string;
  trusted_evidence?: TrustedExecutionReceipt[];
}

export interface ConversationListItem {
  conversation_id: string;
  external_id: string | null;
  agent_id: string | null;
  channel: string;
  message_count: number;
  created_at: string;
  audit_count: number;
  latest_audit_id: string | null;
  latest_audit_status: "completed" | "failed" | null;
  latest_risk_score: number | null;
  latest_risk_level: RiskLevel | string | null;
}

export interface PaginatedConversationListResponse {
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: ConversationListItem[];
}

export interface ConversationMessageResponse {
  message_id: string;
  turn_index: number;
  speaker: string;
  content: string;
  redacted: boolean;
  timestamp: string | null;
  metadata: Record<string, unknown>;
}

export interface ConversationDetailResponse {
  conversation_id: string;
  external_id: string | null;
  agent_id: string | null;
  channel: string;
  message_count: number;
  created_at: string;
  metadata: Record<string, unknown>;
  messages: ConversationMessageResponse[];
  audit_count: number;
  latest_audit_id: string | null;
}

export interface MessageInputPayload {
  message_id?: string;
  turn_index?: number;
  speaker: SpeakerRole;
  content: string;
  timestamp?: string;
  metadata?: Record<string, unknown>;
}

export interface ConversationInputPayload {
  conversation_id?: string;
  external_id?: string;
  agent_id: string;
  channel?: string;
  messages: MessageInputPayload[];
  metadata?: Record<string, unknown>;
}

export interface ConversationIngestionResponse {
  conversation_id: string;
  external_id: string | null;
  agent_id: string;
  channel: string;
  message_count: number;
  status: "created" | "replayed";
  idempotent_replay: boolean;
  created_at: string;
}

export interface ApiErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
    details?: unknown;
  };
  detail?: string;
}
