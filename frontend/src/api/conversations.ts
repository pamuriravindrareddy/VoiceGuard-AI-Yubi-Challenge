import { apiClient } from "./client";
import type {
  ConversationDetailResponse,
  ConversationIngestionResponse,
  ConversationInputPayload,
  PaginatedConversationListResponse,
} from "../types/api";

export async function listConversations(params?: {
  search?: string;
  page?: number;
  page_size?: number;
}): Promise<PaginatedConversationListResponse> {
  const query: Record<string, string | number> = {
    page: params?.page ?? 1,
    page_size: params?.page_size ?? 20,
  };
  if (params?.search && params.search.trim()) {
    query.search = params.search.trim();
  }
  const { data } = await apiClient.get<PaginatedConversationListResponse>("/conversations", {
    params: query,
  });
  return data;
}

export async function getConversationDetail(
  conversationId: string
): Promise<ConversationDetailResponse> {
  const { data } = await apiClient.get<ConversationDetailResponse>(
    `/conversations/${encodeURIComponent(conversationId)}`
  );
  return data;
}

export async function ingestConversation(
  payload: ConversationInputPayload
): Promise<ConversationIngestionResponse> {
  const { data } = await apiClient.post<ConversationIngestionResponse>("/conversations", payload);
  return data;
}
