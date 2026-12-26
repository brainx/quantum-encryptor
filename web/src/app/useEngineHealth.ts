import { useCallback, useEffect, useRef, useState } from "react";
import { fetchHealth } from "../api/client";
import type { Health } from "../api/contracts";

export function useEngineHealth() {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const healthRequestId = useRef(0);
  const initialHealthRequest = useRef<Promise<Health> | null>(null);

  const loadHealth = useCallback(async (retry = false) => {
    const requestId = healthRequestId.current + 1;
    healthRequestId.current = requestId;
    setHealth(null);
    setHealthError(null);
    const request = retry
      ? fetchHealth()
      : (initialHealthRequest.current ?? (initialHealthRequest.current = fetchHealth()));

    try {
      const nextHealth = await request;
      if (requestId === healthRequestId.current) setHealth(nextHealth);
    } catch {
      if (requestId === healthRequestId.current) {
        setHealthError("The local engine status could not be loaded. Restart the app and try again.");
      }
    }
  }, []);

  useEffect(() => {
    void loadHealth();
    return () => {
      healthRequestId.current += 1;
    };
  }, [loadHealth]);

  return { health, healthError, retry: () => void loadHealth(true) };
}
