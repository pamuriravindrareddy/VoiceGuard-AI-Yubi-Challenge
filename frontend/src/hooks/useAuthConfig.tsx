import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import {
  getConfiguredBaseUrl,
  getRuntimeApiKey,
  setConfiguredBaseUrl,
  setRuntimeApiKey,
  type ApiClientError,
} from "../api/client";
import { fetchHealth } from "../api/health";
import type { HealthResponse } from "../types/api";

interface AuthConfigContextValue {
  baseUrl: string;
  hasApiKey: boolean;
  maskedApiKey: string;
  authRevision: number;
  isModalOpen: boolean;
  health: HealthResponse | null;
  healthError: ApiClientError | null;
  openModal: () => void;
  closeModal: () => void;
  saveConfig: (nextBaseUrl: string, nextApiKey: string) => void;
  clearApiKey: () => void;
  refreshHealth: () => Promise<void>;
}

const AuthConfigContext = createContext<AuthConfigContextValue | null>(null);

function maskKey(raw: string): string {
  if (!raw) return "";
  if (raw.length <= 8) return "*".repeat(raw.length);
  return `${raw.slice(0, 4)}...${raw.slice(-4)}`;
}

export function AuthConfigProvider({ children }: { children: ReactNode }) {
  const [baseUrl, setBaseUrl] = useState<string>(() => getConfiguredBaseUrl());
  const [apiKey, setApiKey] = useState<string>(() => getRuntimeApiKey());
  const [authRevision, setAuthRevision] = useState(0);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<ApiClientError | null>(null);

  const refreshHealth = useCallback(async () => {
    try {
      const data = await fetchHealth();
      setHealth(data);
      setHealthError(null);
    } catch (err) {
      setHealth(null);
      setHealthError(err as ApiClientError);
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth, authRevision]);

  const saveConfig = useCallback((nextBaseUrl: string, nextApiKey: string) => {
    setConfiguredBaseUrl(nextBaseUrl);
    setRuntimeApiKey(nextApiKey);
    setBaseUrl(getConfiguredBaseUrl());
    setApiKey(getRuntimeApiKey());
    setAuthRevision((v) => v + 1);
    setIsModalOpen(false);
  }, []);

  const clearApiKey = useCallback(() => {
    setRuntimeApiKey(null);
    setApiKey("");
    setAuthRevision((v) => v + 1);
  }, []);

  return (
    <AuthConfigContext.Provider
      value={{
        baseUrl,
        hasApiKey: apiKey.length > 0,
        maskedApiKey: maskKey(apiKey),
        authRevision,
        isModalOpen,
        health,
        healthError,
        openModal: () => setIsModalOpen(true),
        closeModal: () => setIsModalOpen(false),
        saveConfig,
        clearApiKey,
        refreshHealth,
      }}
    >
      {children}
    </AuthConfigContext.Provider>
  );
}

export function useAuthConfig(): AuthConfigContextValue {
  const ctx = useContext(AuthConfigContext);
  if (!ctx) {
    throw new Error("useAuthConfig must be used inside AuthConfigProvider");
  }
  return ctx;
}
