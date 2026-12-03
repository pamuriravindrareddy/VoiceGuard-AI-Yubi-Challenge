import { apiClient } from "./client";
import type {
  AuditReportDetailResponse,
  AuditStartRequest,
  AuditSummaryResponse,
  DetectionSource,
  InvariantStatus,
  PaginatedAuditListResponse,
  PaginatedFindingsResponse,
  PersistedAIAdvisoryResponse,
  PersistedInvariantResultResponse,
  PersistedRiskBreakdownResponse,
  RiskLevel,
  Severity,
  ViolationCategory,
} from "../types/api";

export interface ListAuditsParams {
  risk_level?: RiskLevel | "";
  audit_status?: "completed" | "failed" | "";
  start_date?: string;
  end_date?: string;
  min_risk_score?: number;
  max_risk_score?: number;
  page?: number;
  page_size?: number;
}

export interface ListFindingsParams {
  severity?: Severity | "";
  category?: ViolationCategory | "";
  source?: DetectionSource | "";
  page?: number;
  page_size?: number;
}

export async function startAudit(
  conversationId: string,
  payload: AuditStartRequest = {}
): Promise<AuditReportDetailResponse> {
  const { data } = await apiClient.post<AuditReportDetailResponse>(
    `/audits/${encodeURIComponent(conversationId)}`,
    payload
  );
  return data;
}

export async function listAudits(
  params: ListAuditsParams = {}
): Promise<PaginatedAuditListResponse> {
  const query: Record<string, string | number> = {
    page: params.page ?? 1,
    page_size: params.page_size ?? 20,
  };
  if (params.risk_level) query.risk_level = params.risk_level;
  if (params.audit_status) query.audit_status = params.audit_status;
  if (params.start_date) query.start_date = params.start_date;
  if (params.end_date) query.end_date = params.end_date;
  if (params.min_risk_score !== undefined) query.min_risk_score = params.min_risk_score;
  if (params.max_risk_score !== undefined) query.max_risk_score = params.max_risk_score;

  const { data } = await apiClient.get<PaginatedAuditListResponse>("/audits", { params: query });
  return data;
}

export async function getConversationAudits(
  conversationId: string,
  page = 1,
  pageSize = 20
): Promise<PaginatedAuditListResponse> {
  const { data } = await apiClient.get<PaginatedAuditListResponse>(
    `/audits/conversation/${encodeURIComponent(conversationId)}`,
    { params: { page, page_size: pageSize } }
  );
  return data;
}

export async function getAuditDetail(auditId: string): Promise<AuditReportDetailResponse> {
  const { data } = await apiClient.get<AuditReportDetailResponse>(
    `/audits/${encodeURIComponent(auditId)}`
  );
  return data;
}

export async function getAuditSummary(auditId: string): Promise<AuditSummaryResponse> {
  const { data } = await apiClient.get<AuditSummaryResponse>(
    `/audits/${encodeURIComponent(auditId)}/summary`
  );
  return data;
}

export async function getAuditFindings(
  auditId: string,
  params: ListFindingsParams = {}
): Promise<PaginatedFindingsResponse> {
  const query: Record<string, string | number> = {
    page: params.page ?? 1,
    page_size: params.page_size ?? 50,
  };
  if (params.severity) query.severity = params.severity;
  if (params.category) query.category = params.category;
  if (params.source) query.source = params.source;

  const { data } = await apiClient.get<PaginatedFindingsResponse>(
    `/audits/${encodeURIComponent(auditId)}/findings`,
    { params: query }
  );
  return data;
}

export async function getAuditInvariants(
  auditId: string,
  statusFilter?: InvariantStatus | ""
): Promise<PersistedInvariantResultResponse[]> {
  const params = statusFilter ? { status: statusFilter } : undefined;
  const { data } = await apiClient.get<PersistedInvariantResultResponse[]>(
    `/audits/${encodeURIComponent(auditId)}/invariants`,
    { params }
  );
  return data;
}

export async function getAuditAdvisories(auditId: string): Promise<PersistedAIAdvisoryResponse[]> {
  const { data } = await apiClient.get<PersistedAIAdvisoryResponse[]>(
    `/audits/${encodeURIComponent(auditId)}/advisories`
  );
  return data;
}

export async function getAuditRiskBreakdown(
  auditId: string
): Promise<PersistedRiskBreakdownResponse> {
  const { data } = await apiClient.get<PersistedRiskBreakdownResponse>(
    `/audits/${encodeURIComponent(auditId)}/risk-breakdown`
  );
  return data;
}
