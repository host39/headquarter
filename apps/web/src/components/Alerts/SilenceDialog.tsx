import { createSilence } from "@web/api/alerts";
import { Button } from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Select } from "@web/components/Form/Controls";
import { Problem } from "@web/components/Form/Problem";
import { useDevices } from "@web/hooks/data";
import { useAlertRules } from "@web/hooks/useAlerts";
import { useAsync } from "@web/hooks/useAsync";
import { useChange } from "@web/hooks/useChange";
import { ruleName, SILENCE_MINUTES } from "@web/lib/alerts";
import { type FC, useState } from "react";

type SilenceDialogProps = { deviceId?: string; rule?: string; onClose: () => void };

/** Holds back messages about alerts for a while. */
export const SilenceDialog: FC<SilenceDialogProps> = ({ deviceId = "", rule = "", onClose }) => {
  const devices = useDevices().data ?? [];
  const rules = useAlertRules().data?.rules ?? [];
  const [chosen, setChosen] = useState({ deviceId, rule, minutes: "480" });
  const { busy, problem, run } = useAsync();
  const silence = useChange(createSilence, ["alerts", "activity"], { quiet: true });
  const change = (part: Partial<typeof chosen>) => setChosen((old) => ({ ...old, ...part }));
  return (
    <Dialog
      title="Silence Alerts"
      note="Alerts still show here, but no push message or email is sent."
      onClose={onClose}
      onSubmit={() =>
        void run(async () => {
          await silence.mutateAsync({
            deviceId: chosen.deviceId || null,
            rule: chosen.rule || null,
            minutes: Number(chosen.minutes),
          });
          onClose();
        })
      }
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            Silence
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Select
          label="Device"
          value={chosen.deviceId}
          options={[
            ["", "Every Device"],
            ...devices.map(({ id, name }): [string, string] => [id, name]),
          ]}
          onChange={(value) => change({ deviceId: value })}
        />
        <Select
          label="Rule"
          value={chosen.rule}
          options={[
            ["", "Every Rule"],
            ...rules.map(({ key }): [string, string] => [key, ruleName(key)]),
          ]}
          onChange={(value) => change({ rule: value })}
        />
        <Select
          label="For"
          value={chosen.minutes}
          options={SILENCE_MINUTES}
          onChange={(minutes) => change({ minutes })}
        />
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};
