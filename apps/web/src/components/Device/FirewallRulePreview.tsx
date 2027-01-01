import {
  fetchRulePreview,
  needsSites,
  PREVIEW_MAX_BYTES,
  type PreviewOutcome,
  type PreviewTarget,
  previewRequest,
  RULE_MODES,
  type RuleMode,
} from "@web/api/firewallPreview";
import { getToken, subscribeToken } from "@web/auth/token";
import { Button } from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Select } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";

export const RULE_MODE_NAMES: Record<RuleMode, string> = {
  allow: "Allow",
  block: "Block",
  limit: "Limit",
  except: "Except",
};
const MODE_OPTIONS = RULE_MODES.map((mode): [RuleMode, string] => [mode, RULE_MODE_NAMES[mode]]);

const MESSAGES = {
  invalid: "The firewall rejected this rule. Check the mode and site list.",
  stale_revision: "The firewall rules changed. Reload the current rules to preview again.",
  stale_target: "This workload changed. Reload the current rules to preview again.",
  denied: "Your access to preview firewall rules ended. Reload the current rules.",
  stopped: "The firewall service is stopped on this device.",
  incompatible: "This firewall service version cannot preview rules.",
  unsupported: "The device Agent does not support rule previews.",
  unavailable: "The firewall could not preview this rule. Try again.",
} satisfies Record<Exclude<PreviewOutcome["state"], "available">, string>;

const BLOCKED = {
  first_packet_unverified: "This container’s first packet has not been verified.",
  container_enforcement_unavailable: "Firewall enforcement is unavailable for this container.",
};

type Load =
  | { state: "loading" }
  | { state: "problem"; text: string }
  | { state: "finished"; outcome: PreviewOutcome };

function requiresReload(outcome: PreviewOutcome) {
  return ["denied", "stale_revision", "stale_target"].includes(outcome.state);
}

function Result({ load }: { load: Load }) {
  if (load.state === "loading") return <p role="status">Checking the rule on the device…</p>;
  if (load.state === "problem") return <Problem text={load.text} />;
  const { outcome } = load;
  if (outcome.state !== "available") return <Problem text={MESSAGES[outcome.state]} />;
  return (
    <p role="status" className="font-medium">
      {outcome.preview.can_activate
        ? "This rule can activate."
        : `This rule cannot activate. ${BLOCKED[outcome.preview.reason]}`}
    </p>
  );
}

type PreviewProps = {
  deviceId: string;
  name: string;
  target: PreviewTarget;
  mode: RuleMode;
  onClose: () => void;
  onReload: () => void;
  onConflict: () => void;
};

export function FirewallRulePreview({
  deviceId,
  name,
  target,
  mode: initialMode,
  onClose,
  onReload,
  onConflict,
}: PreviewProps) {
  const [mode, setMode] = useState(initialMode);
  const [sites, setSites] = useState("");
  const [load, setLoad] = useState<Load>();
  const request = useRef<AbortController | null>(null);
  const sitesId = useId();
  const reload = load?.state === "finished" && requiresReload(load.outcome);

  const cancel = useCallback(() => {
    request.current?.abort();
    request.current = null;
  }, []);

  useLayoutEffect(() => {
    const token = getToken();
    const dismiss = () => {
      cancel();
      onClose();
    };
    const unsubscribe = subscribeToken(() => {
      if (token !== getToken()) dismiss();
    });
    const checkVisibility = () => {
      if (document.visibilityState !== "visible") dismiss();
    };
    document.addEventListener("visibilitychange", checkVisibility);
    window.addEventListener("offline", dismiss);
    window.addEventListener("pagehide", dismiss);
    return () => {
      cancel();
      unsubscribe();
      document.removeEventListener("visibilitychange", checkVisibility);
      window.removeEventListener("offline", dismiss);
      window.removeEventListener("pagehide", dismiss);
    };
  }, [cancel, onClose]);

  function edit() {
    cancel();
    setLoad(undefined);
  }

  async function submit() {
    if (request.current || reload || !navigator.onLine || document.visibilityState !== "visible") {
      return;
    }
    const input = previewRequest(target, mode, sites);
    if (!input.request) {
      setLoad({ state: "problem", text: input.error });
      return;
    }

    const controller = new AbortController();
    request.current = controller;
    setLoad({ state: "loading" });
    const outcome = await fetchRulePreview(deviceId, input.request, controller.signal);
    if (controller.signal.aborted || request.current !== controller) return;
    request.current = null;
    if (requiresReload(outcome)) {
      setSites("");
      onConflict();
    }
    setLoad({ state: "finished", outcome });
  }

  return (
    <Dialog
      title="Preview Rule"
      note={`${name} · Read-only preview`}
      onClose={onClose}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>Close</Button>
          {reload ? (
            <Button variant="primary" onClick={onReload}>
              Reload Rules
            </Button>
          ) : (
            <Button type="submit" variant="primary" disabled={load?.state === "loading"}>
              Preview
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-4">
        {!reload && (
          <>
            <Select
              label="Mode"
              options={MODE_OPTIONS}
              value={mode}
              onChange={(next) => {
                edit();
                setMode(next);
                if (!needsSites(next)) setSites("");
              }}
            />
            {needsSites(mode) && (
              <div className="flex flex-col gap-1.5">
                <label className="field-label" htmlFor={sitesId}>
                  Sites
                </label>
                <textarea
                  id={sitesId}
                  className="control min-h-24"
                  aria-describedby={`${sitesId}-hint`}
                  autoComplete="off"
                  spellCheck={false}
                  autoCapitalize="none"
                  maxLength={PREVIEW_MAX_BYTES}
                  value={sites}
                  onChange={(event) => {
                    edit();
                    setSites(event.currentTarget.value);
                  }}
                />
                <p id={`${sitesId}-hint`} className="text-sm text-muted">
                  Enter one site per line.
                </p>
              </div>
            )}
          </>
        )}
        {load && <Result load={load} />}
      </div>
    </Dialog>
  );
}
