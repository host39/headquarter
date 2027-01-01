import { ApiError } from "@web/api/client";
import {
  type ActivityContainer,
  type FirewallActivityEvent,
  type FirewallActivityKind,
  type FirewallActivityRequest,
  type FirewallActivityResponse,
  fetchFirewallActivity,
} from "@web/api/firewallActivity";
import { useEffect, useRef, useState } from "react";

type Filter = { kind?: FirewallActivityKind; search?: string };
type Read = "start" | "older_page" | "incremental";
type Ready = {
  receipt: string;
  generation: string;
  rows: Map<string, FirewallActivityEvent>;
  hasOlder: boolean;
  canReadChanges: boolean;
  recovered: boolean;
};
type Failure = Exclude<
  FirewallActivityResponse["result"]["state"],
  "page" | "changes" | "unchanged" | "closed"
>;
type State = { view?: Ready; busy?: Read; failure?: Failure };
const LIMIT = 40;
const POLL_DELAY = 12_000;
// Container Activity relies on the Policy catalogue, which expires after 30 seconds.
const SCOPED_POLL_DELAY = 6_000;
const PAGE_GAP = 750;
// The Hub's one-use receipts expire 45 seconds after the view is admitted.
const VIEW_LIFETIME = 45_000;

function canIncrement(view?: Ready) {
  return view?.canReadChanges && !view.hasOlder;
}

type Page = Extract<FirewallActivityResponse["result"], { state: "page" }>["activity"];
type Changes = Extract<FirewallActivityResponse["result"], { state: "changes" }>["activity"];

function acceptPage(receipt: string, page: Page, prior?: Ready): State {
  if (prior && prior.generation !== page.generation) return { failure: "cursor_reset" };
  const rows = new Map(prior?.rows);
  for (const row of page.entries) {
    if (!rows.has(row.id)) rows.set(row.id, row);
  }
  return {
    view: {
      receipt,
      generation: page.generation,
      rows,
      hasOlder: page.has_older,
      canReadChanges: prior?.canReadChanges ?? page.can_read_changes,
      recovered: Boolean(prior?.recovered || page.recovered),
    },
  };
}

function acceptChanges(receipt: string, changes: Changes, prior: Ready): State {
  if (changes.generation !== prior.generation) return { failure: "cursor_reset" };
  const rows = new Map(prior.rows);
  for (const id of changes.deleted) rows.delete(id);
  for (const row of changes.upserts) rows.set(row.id, row);
  return { view: { ...prior, receipt, rows } };
}

function accept(response: FirewallActivityResponse, op: Read, prior?: Ready): State {
  const { receipt, result } = response;
  const previous = op === "start" ? undefined : prior;
  switch (result.state) {
    case "page":
      return receipt && op !== "incremental"
        ? acceptPage(receipt, result.activity, previous)
        : { failure: "cursor_reset" };
    case "changes":
      return receipt && op === "incremental" && prior
        ? acceptChanges(receipt, result.activity, prior)
        : { failure: "cursor_reset" };
    case "unchanged":
    case "closed":
      return { failure: "cursor_reset" };
    default:
      return { failure: result.state };
  }
}

function requestError(error: unknown): Failure {
  return error instanceof ApiError && [401, 403, 404].includes(error.status)
    ? "denied"
    : "unavailable";
}

function canRead(signal: AbortSignal) {
  return !signal.aborted && document.visibilityState === "visible";
}

async function read(id: string, request: FirewallActivityRequest, signal: AbortSignal) {
  const response = await fetchFirewallActivity(id, request, signal);
  if (request.query.op !== "start" || response.result.state !== "unavailable" || response.receipt) {
    return response;
  }
  // The last Policy or Close result can reach the browser before the Agent polls again.
  await new Promise((resolve) => setTimeout(resolve, PAGE_GAP));
  return canRead(signal) ? fetchFirewallActivity(id, request, signal) : response;
}

export function useFirewallActivity(id: string, filter: Filter, scope?: ActivityContainer) {
  const [state, setState] = useState<State>({ busy: "start" });
  const action = useRef<(mode: "older" | "refresh") => void>(() => {});
  const { kind, search } = filter;
  const { targetId, runtime, instance, ownerUid, incarnation } = scope ?? {};

  useEffect(() => {
    const container =
      targetId !== undefined &&
      runtime !== undefined &&
      instance !== undefined &&
      ownerUid !== undefined &&
      incarnation !== undefined
        ? { targetId, runtime, instance, ownerUid, incarnation }
        : undefined;
    let current: Ready | undefined;
    let active: AbortController | undefined;
    let timer: ReturnType<typeof setTimeout>;
    let expiry: ReturnType<typeof setTimeout>;
    let disposed = false;

    async function close(receipt?: string | null) {
      if (!receipt) return;
      // The receipt is best effort on navigation. In-flight continuations may have consumed it.
      await fetchFirewallActivity(id, { container, receipt, query: { op: "close" } }).catch(
        () => undefined
      );
    }

    function expire() {
      clearTimeout(timer);
      active?.abort();
      void close(current?.receipt);
      current = undefined;
      setState({ failure: "cursor_reset" });
    }

    function finish(response: FirewallActivityResponse, op: Read, prior?: Ready) {
      const next = accept(response, op, prior);
      current = next.view;
      setState(next);
      if (!current) {
        clearTimeout(expiry);
        void close(response.receipt);
        return;
      }
      if (!canIncrement(current)) return;
      const more = response.result.state === "changes" && response.result.activity.has_more;
      const catchUp = more || (container && op !== "incremental");
      const pollDelay = container ? SCOPED_POLL_DELAY : POLL_DELAY;
      timer = setTimeout(() => void run("incremental"), catchUp ? PAGE_GAP : pollDelay);
    }

    function getRequest(op: Read, prior?: Ready): FirewallActivityRequest | undefined {
      if (op === "start")
        return { container, query: { op, filter: { kind, search }, limit: LIMIT } };
      if (prior && (op !== "incremental" || canIncrement(prior))) {
        return { container, receipt: prior.receipt, query: { op, limit: LIMIT } };
      }
      return undefined;
    }

    async function receive(
      request: FirewallActivityRequest,
      op: Read,
      prior: Ready | undefined,
      signal: AbortSignal
    ) {
      if (op === "start") {
        clearTimeout(expiry);
        await close(prior?.receipt);
      }
      if (!canRead(signal)) return;
      if (op === "start") expiry = setTimeout(expire, VIEW_LIFETIME);
      const response = await read(id, request, signal);
      if (!canRead(signal)) {
        void close(response.receipt);
        return;
      }
      finish(response, op, prior);
    }

    function fail(error: unknown, signal: AbortSignal) {
      if (signal.aborted) return;
      clearTimeout(expiry);
      current = undefined;
      setState({ failure: requestError(error) });
    }

    async function run(op: Read) {
      if (disposed || active || document.visibilityState !== "visible") return;
      const prior = current;
      const request = getRequest(op, prior);
      if (!request) return;
      clearTimeout(timer);
      const controller = new AbortController();
      const { signal } = controller;
      active = controller;
      if (op === "start") current = undefined;
      setState({ view: current, busy: op });
      try {
        await receive(request, op, prior, signal);
      } catch (error) {
        fail(error, signal);
      } finally {
        active = undefined;
      }
    }

    action.current = (mode) => {
      if (mode === "older") {
        if (current?.hasOlder) void run("older_page");
      } else {
        void run(canIncrement(current) ? "incremental" : "start");
      }
    };
    void run("start");
    return () => {
      disposed = true;
      clearTimeout(timer);
      clearTimeout(expiry);
      active?.abort();
      void close(current?.receipt);
    };
  }, [id, kind, search, targetId, runtime, instance, ownerUid, incarnation]);

  return { ...state, request: (mode: "older" | "refresh") => action.current(mode) };
}
