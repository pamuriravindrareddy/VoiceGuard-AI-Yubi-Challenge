import axios, { AxiosError, type AxiosInstance } from "axios";
import type { ApiErrorEnvelope } from "../types/api";

const API_KEY_STORAGE = "voiceguard_runtime_api_key";
const BASE_URL_STORAGE = "voiceguard_runtime_base_url";

export const DEFAULT_API_BASE_URL =
  (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim().replace(/\/+$/, "") ||
  "http://localhost:8000/api/v1";

export class ApiClientError extends Error {
  readonly status: number | null;
  readonly code: string;
  readonly details: unknown;

  constructor(message: string, status: number | null, code = "api_error", details?: unknown) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function getConfiguredBaseUrl(): string {
  try {
    const custom = window.sessionStorage.getItem(BASE_URL_STORAGE);
    if (custom && custom.trim()) {
      return custom.trim().replace(/\/+$/, "");
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts
  }
  return DEFAULT_API_BASE_URL;
}

export function setConfiguredBaseUrl(url: string | null): void {
  try {
    if (!url || !url.trim()) {
      window.sessionStorage.removeItem(BASE_URL_STORAGE);
    } else {
      window.sessionStorage.setItem(BASE_URL_STORAGE, url.trim().replace(/\/+$/, ""));
    }
  } catch {
    // Ignore storage errors
  }
}

export function getRuntimeApiKey(): string {
  try {
    return window.sessionStorage.getItem(API_KEY_STORAGE) ?? "";
  } catch {
    return "";
  }
}

export function setRuntimeApiKey(key: string | null): void {
  try {
    if (!key || !key.trim()) {
      window.sessionStorage.removeItem(API_KEY_STORAGE);
    } else {
      window.sessionStorage.setItem(API_KEY_STORAGE, key.trim());
    }
  } catch {
    // Ignore storage errors
  }
}

export function normalizeApiError(error: unknown): ApiClientError {
  if (error instanceof ApiClientError) {
    return error;
  }
  if (axios.isAxiosError(error)) {
    const axErr = error as AxiosError<ApiErrorEnvelope>;
    const status = axErr.response?.status ?? null;
    const payload = axErr.response?.data;

    if (payload?.error?.message) {
      return new ApiClientError(
        payload.error.message,
        status,
        payload.error.code ?? "api_error",
        payload.error.details
      );
    }
    if (payload?.detail) {
      return new ApiClientError(
        payload.detail,
        status,
        status === 401 ? "unauthorized" : "http_error"
      );
    }
    if (axErr.code === "ERR_NETWORK" || status === null) {
      return new ApiClientError(
        `Unable to reach backend API at ${getConfiguredBaseUrl()}. Ensure the FastAPI server is running and CORS allows this origin.`,
        null,
        "network_error"
      );
    }
    return new ApiClientError(axErr.message || "Request failed.", status, "http_error");
  }
  if (error instanceof Error) {
    return new ApiClientError(error.message, null, "unexpected_error");
  }
  return new ApiClientError("An unknown API error occurred.", null, "unexpected_error");
}

export const apiClient: AxiosInstance = axios.create({
  timeout: 15000,
  headers: {
    "Content-Type": "application/json",
  },
});

apiClient.interceptors.request.use((config) => {
  config.baseURL = getConfiguredBaseUrl();
  const key = getRuntimeApiKey();
  if (key) {
    config.headers.set("X-API-Key", key);
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => Promise.reject(normalizeApiError(error))
);
