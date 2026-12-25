import type { AlertRulesDto } from "@headquarter/contracts";
import { endSilence, testChannels } from "@web/api/alerts";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Pill } from "@web/components/Pill";
import { notify } from "@web/components/Shell/Notices";
import { Loaded } from "@web/components/Suspense/Loaded";
import { useDevices } from "@web/hooks/data";
import { useAlertRules, useSilences } from "@web/hooks/useAlerts";
import { useChange } from "@web/hooks/useChange";
import { channelName, ruleName, SEVERITIES } from "@web/lib/alerts";
import { when } from "@web/lib/time";
import type { FC } from "react";

export const SilencesCard: FC<{ onSilence: () => void }> = ({ onSilence }) => {
  const silences = useSilences();
  const devices = useDevices().data ?? [];
  const end = useChange(endSilence, ["alerts", "activity"]);
  const deviceName = (id: string | null) =>
    id ? (devices.find((device) => device.id === id)?.name ?? "Another Device") : "Every Device";
  return (
    <Card
      title="Silences"
      actions={
        <Button small onClick={onSilence}>
          Silence Alerts
        </Button>
      }
    >
      <Loaded of={silences} empty={silences.data?.length === 0 && "Nothing Is Silenced"}>
        <ul className="px-4">
          {silences.data?.map(({ id, deviceId, rule, endsAt }) => {
            const name = `${rule ? ruleName(rule) : "Every Rule"}, ${deviceName(deviceId)}`;
            return (
              <li key={id} className="list-row">
                <span className="min-w-0 flex-1">
                  <span className="block font-medium break-words">{name}</span>
                  <span className="block text-[13px] text-muted">Until {when(endsAt)}</span>
                </span>
                <Button
                  small
                  aria-label={`End The Silence Of ${name}`}
                  disabled={end.isPending}
                  onClick={() => end.mutate(id)}
                >
                  End
                </Button>
              </li>
            );
          })}
        </ul>
      </Loaded>
    </Card>
  );
};

const Channels: FC<{ rules: AlertRulesDto }> = ({ rules }) => {
  const test = useChange(async () => {
    const results = await testChannels();
    notify(
      results
        .map(({ channel, sent }) => `${channelName(channel)} ${sent ? "sent" : "failed"}`)
        .join(", ")
    );
  }, []);
  if (rules.channels.length === 0) {
    return (
      <p className="px-4 py-8 text-center text-muted">
        No push or email is set up, so alerts only show here.
      </p>
    );
  }
  return (
    <div className="flex items-center gap-3 px-4 py-3">
      <p className="flex-1 font-medium">{rules.channels.map(channelName).join(", ")}</p>
      <Button small disabled={test.isPending} onClick={() => test.mutate(undefined)}>
        Send Test Message
      </Button>
    </div>
  );
};

export const ChannelsCard: FC = () => {
  const rules = useAlertRules();
  return (
    <Card title="Sent To">
      <Loaded of={rules}>{rules.data && <Channels rules={rules.data} />}</Loaded>
    </Card>
  );
};

export const RulesCard: FC = () => {
  const rules = useAlertRules();
  const error = rules.data?.error;
  return (
    <Card
      title="Rules"
      note={
        rules.data?.path ? (
          <code className="font-mono break-all">{rules.data.path}</code>
        ) : (
          "Built In"
        )
      }
    >
      <Loaded of={rules}>
        {error && (
          <p role="alert" className="mx-4 mt-3 rounded-xl bg-down-tint px-4 py-3 text-down-fg">
            {error.line !== null && `Line ${error.line}: `}
            {error.message} The last good rules stay in use.
          </p>
        )}
        <ul className="px-4">
          {rules.data?.rules.map(({ key, severity, enabled, condition }) => (
            <li key={key} className="list-row">
              <span className="min-w-0 flex-1">
                <span className="block font-medium">{ruleName(key)}</span>
                <span className="block text-[13px] break-words text-muted">{condition}</span>
              </span>
              <Pill tone={severity === "critical" && enabled ? "down" : "neutral"}>
                {enabled ? SEVERITIES[severity] : "Off"}
              </Pill>
            </li>
          ))}
        </ul>
      </Loaded>
    </Card>
  );
};
