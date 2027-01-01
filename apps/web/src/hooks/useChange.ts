import { describe } from "@web/api/client";
import { notify } from "@web/components/Shell/Notices";
import { type Topic, useRefresh } from "@web/hooks/RefreshScope";
import { useEffect, useRef, useState } from "react";

type Outcome<T> = { status: "saved"; data: T } | { status: "failed"; error: Error };
type Change<T> = { status: "idle" | "saving" } | Outcome<T>;

async function save<T>(change: () => Promise<T>): Promise<Outcome<T>> {
  try {
    return { status: "saved", data: await change() };
  } catch (error) {
    return { status: "failed", error: error instanceof Error ? error : new Error(describe(error)) };
  }
}

/** A change refreshes its topics on success or failure because the server may have applied it. */
export function useChange<Input, Output>(
  change: (input: Input, signal: AbortSignal) => Promise<Output>,
  topics: Topic[],
  { quiet = false } = {}
) {
  const scope = useRefresh();
  const [result, setResult] = useState<Change<Output>>({ status: "idle" });
  const sequence = useRef(0);
  useEffect(
    () => () => {
      sequence.current += 1;
    },
    []
  );

  const mutateAsync = async (
    input: Input,
    {
      onSuccess,
      onError,
    }: { onSuccess?: (data: Output) => void; onError?: (error: Error) => void } = {}
  ) => {
    const saved = ++sequence.current;
    const isCurrent = () => saved === sequence.current && scope.isCurrent();
    setResult({ status: "saving" });
    const controller = new AbortController();
    const stopWatching = scope.watch(controller);
    const outcome = await save(() => {
      controller.signal.throwIfAborted();
      return change(input, controller.signal);
    }).finally(stopWatching);
    if (outcome.status === "failed" && !quiet && scope.isCurrent()) notify(describe(outcome.error));
    await scope.refresh(topics);
    if (isCurrent()) setResult(outcome);
    if (outcome.status === "failed") {
      if (isCurrent()) onError?.(outcome.error);
      throw outcome.error;
    }
    if (isCurrent()) onSuccess?.(outcome.data);
    return outcome.data;
  };

  return {
    reset: () => {
      sequence.current += 1;
      setResult({ status: "idle" });
    },
    mutateAsync,
    mutate: (...args: Parameters<typeof mutateAsync>) =>
      void mutateAsync(...args).catch(() => undefined),
    data: result.status === "saved" ? result.data : undefined,
    error: result.status === "failed" ? result.error : null,
    isPending: result.status === "saving",
    isSuccess: result.status === "saved",
  };
}
