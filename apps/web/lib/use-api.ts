"use client";
import { useCallback, useEffect, useState } from "react";
import { errorMessage } from "./api";

type Result<T> = { data?: T; error?: unknown; response: Response };

export type Loaded<T> = {
  data: T | undefined;
  error: string | null;
  status: number | null;
  loading: boolean;
  reload: () => void;
};

// Runs an API call on mount (and on reload) and keeps its data, error text and HTTP status.
export function useApi<T>(call: () => Promise<Result<{ data: T }>>, deps: unknown[] = []): Loaded<T> {
  const [state, setState] = useState<Omit<Loaded<T>, "reload">>({
    data: undefined, error: null, status: null, loading: true,
  });
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true }));
    call()
      .then((r) => {
        if (!live) return;
        if (r.data) setState({ data: r.data.data, error: null, status: r.response.status, loading: false });
        else setState({ data: undefined, error: errorMessage(r.error), status: r.response.status, loading: false });
      })
      .catch(() => live && setState({ data: undefined, error: "Network error.", status: null, loading: false }));
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick, ...deps]);
  return { ...state, reload };
}
