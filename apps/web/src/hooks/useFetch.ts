import { ApiError } from "@web/api/client";
import { type Topic, useRefresh } from "@web/hooks/RefreshScope";
import { usePoll } from "@web/hooks/usePoll";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

export type Read<T> = (
  signal: AbortSignal,
  previous: T | undefined,
  publish: (data: T) => void
) => Promise<T>;

type Saved<T> = { key: string; keep?: string; data: T; at: number };

type Load<T> =
  | { key: string; phase: "loading"; extending: boolean; saved?: Saved<T> }
  | { key: string; phase: "ready"; saved: Saved<T> }
  | { key: string; phase: "failed"; saved?: Saved<T>; error: unknown };

export type FetchOptions = {
  key?: unknown[];
  topic?: Topic;
  enabled?: boolean;
  pollMs?: number | false;
  keep?: string;
  freshMs?: number;
};

function delay(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve) => {
    const done = () => {
      window.clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = window.setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

export async function retryRead<T>(read: () => Promise<T>, signal: AbortSignal) {
  for (let attempt = 0; ; attempt += 1) {
    signal.throwIfAborted();
    try {
      return await read();
    } catch (error) {
      if (signal.aborted || error instanceof ApiError || attempt === 2) throw error;
      await delay(1000 * 2 ** attempt, signal);
    }
  }
}

function loadFor<T>(saved: Saved<T> | undefined, key: string) {
  return saved?.key === key ? saved : undefined;
}

export function useFetch<T>(
  read: Read<T>,
  {
    key: parts = [],
    topic,
    enabled = true,
    pollMs = false,
    keep,
    freshMs = 5000,
  }: FetchOptions = {}
) {
  const scope = useRefresh();
  const key = JSON.stringify(parts);
  const [load, setLoad] = useState<Load<T>>();
  const reader = useRef(read);
  const active = useRef<AbortController>(undefined);
  const saved = useRef<Saved<T>>(undefined);

  useLayoutEffect(() => {
    reader.current = read;
  }, [read]);

  const run = useCallback(
    async (replace: boolean, readMore?: Read<T>) => {
      const canRead = enabled && scope.isCurrent() && navigator.onLine;
      if (!canRead || (active.current && !replace)) return;
      active.current?.abort();
      const controller = new AbortController();
      const stopWatching = scope.watch(controller);
      const { signal } = controller;
      active.current = controller;
      const extending = readMore !== undefined;
      const request = readMore ?? reader.current;
      const update = (data: T, ready: boolean) => {
        if (signal.aborted) return;
        const next = { key, keep, data, at: Date.now() };
        saved.current = next;
        setLoad(
          ready
            ? { key, phase: "ready", saved: next }
            : { key, phase: "loading", extending, saved: next }
        );
      };
      const previous = loadFor(saved.current, key)?.data;
      setLoad({ key, phase: "loading", extending, saved: saved.current });
      try {
        const data = await retryRead(
          () => request(signal, previous, (part) => update(part, false)),
          signal
        );
        update(data, true);
      } catch (error) {
        if (signal.aborted) return;
        setLoad({ key, phase: "failed", error, saved: saved.current });
      } finally {
        stopWatching();
        if (active.current === controller) active.current = undefined;
      }
    },
    [enabled, key, keep, scope]
  );

  const reload = useCallback(() => run(true), [run]);

  useEffect(() => {
    if (!enabled) return;
    const unregister = topic && scope.register(topic, reload);
    void reload();
    return () => {
      unregister?.();
      active.current?.abort();
      active.current = undefined;
    };
  }, [enabled, reload, scope, topic]);

  const current = enabled && load?.key === key ? load : undefined;
  const waiting = !current || current.phase === "loading";
  const recent = loadFor(current?.saved, key);
  const placeholder =
    waiting && keep !== undefined && keep === load?.saved?.keep ? load.saved : undefined;
  const result = enabled ? (recent ?? placeholder) : undefined;

  usePoll(
    (interval) => {
      if (interval || !recent || Date.now() - recent.at >= freshMs) void run(false);
    },
    enabled,
    pollMs
  );

  return {
    data: result?.data,
    dataUpdatedAt: result?.at ?? 0,
    error: current?.phase === "failed" ? current.error : null,
    isError: current?.phase === "failed",
    isPending: waiting && !result,
    isFetching: enabled && waiting,
    isExtending: current?.phase === "loading" && current.extending,
    reload,
    extend: (readMore: Read<T>) => run(true, readMore),
  };
}
