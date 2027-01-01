import { useMutation, useQueryClient } from "@tanstack/react-query";
import { describe } from "@web/api/client";
import { notify } from "@web/components/Shell/Notices";

/** The first part of every query key, so a change can refresh what it touches. */
export type Topic =
  | "devices"
  | "activity"
  | "alerts"
  | "commands"
  | "tokens"
  | "passkeys"
  | "hub-key"
  | "apps"
  | "people"
  | "sessions"
  | "me";

/**
 * A change on the server. What is shown about `topics` loads again when it is done, and a failure
 * is said unless a form shows it (`quiet`).
 */
export function useChange<Input, Output>(
  change: (input: Input) => Promise<Output>,
  topics: Topic[],
  { quiet = false } = {}
) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: change,
    onError: (error) => {
      if (!quiet) notify(describe(error));
    },
    onSettled: () =>
      Promise.all(topics.map((topic) => client.invalidateQueries({ queryKey: [topic] }))),
  });
}
