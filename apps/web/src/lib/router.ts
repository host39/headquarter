import type { CommandDto, CommandState } from "@headquarter/contracts";
import type { Row } from "@web/lib/fields";
import { z } from "zod";

/** An entry of the router's settings, from the device's report and the changes sent to it. */
export type Managed = {
  /** Its name: the hostname, or the target of a route. */
  key: string;
  /** What the router reports, or what was sent while it did not report it yet. */
  row: Row;
  /** The newest change of it, if Headquarter ever sent one. */
  change?: CommandDto;
  /** Whether the router has it. */
  present: boolean;
};

const changeSchema = z.object({ op: z.enum(["put", "remove"]) }).catchall(z.string());

const OPEN = new Set<CommandState>(["queued", "sent", "awaitingOwner", "failed", "noResult"]);

/**
 * The entries of `rows` with the newest change of each. Entries that were sent and are not on the
 * router come first, so a failure is seen. `commands` are newest first, `name` is the field that
 * names an entry.
 */
export function managedEntries(
  rows: Row[],
  commands: CommandDto[],
  capability: string,
  name: string
): Managed[] {
  const newest = new Map<string, { change: CommandDto; row: Row }>();
  for (const change of commands) {
    const input = changeSchema.safeParse(change.arguments).data;
    const key = input?.[name];
    if (change.capability !== capability || !input || !key || newest.has(key)) continue;
    const { op: _, ...row } = input;
    newest.set(key, { change, row });
  }
  const reported = new Set(rows.map((row) => row[name]));
  const sent = [...newest]
    .filter(([key, { change }]) => !reported.has(key) && OPEN.has(change.state))
    .map(([key, { change, row }]) => ({ key, row, change, present: false }));
  const present = rows.map((row) => {
    const key = row[name] ?? "";
    return { key, row, change: newest.get(key)?.change, present: true };
  });
  return [...sent, ...present];
}
