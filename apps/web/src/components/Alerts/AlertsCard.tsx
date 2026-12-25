import type { AlertDto } from "@headquarter/contracts";
import { type AlertsQuery, acknowledgeAlert } from "@web/api/alerts";
import { Button } from "@web/components/Button/Button";
import { Card } from "@web/components/Card/Card";
import { Pill } from "@web/components/Pill";
import { Loaded } from "@web/components/Suspense/Loaded";
import { useAlerts } from "@web/hooks/useAlerts";
import { useChange } from "@web/hooks/useChange";
import { progress, SEVERITIES } from "@web/lib/alerts";
import { devicePath } from "@web/routes/path";
import type { FC } from "react";
import { LuBellOff, LuCheck, LuTriangleAlert } from "react-icons/lu";
import { Link } from "react-router-dom";

type RowProps = { alert: AlertDto; onSilence?: (alert: AlertDto) => void };

const Row: FC<RowProps> = ({ alert, onSilence }) => {
  const acknowledge = useChange(acknowledgeAlert, ["alerts"]);
  const open = !alert.resolvedAt;
  const tone = alert.severity === "critical" ? "down" : "degraded";
  return (
    <li className="flex flex-wrap items-center gap-3 border-b border-divider px-4 py-(--row) last:border-b-0">
      <div className="min-w-48 flex-1">
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <Link
            data-row
            to={devicePath(alert.deviceId)}
            className="font-medium break-words hover:text-accent"
          >
            {alert.deviceName}
          </Link>
          <Pill tone={open ? tone : "neutral"} icon={open && <LuTriangleAlert aria-hidden />}>
            {SEVERITIES[alert.severity]}
          </Pill>
          {alert.silenced && <Pill icon={<LuBellOff aria-hidden />}>Silenced</Pill>}
        </p>
        <p className="break-words">{alert.summary}</p>
        <p className="text-[13px] text-muted">{progress(alert)}</p>
      </div>
      {open && (
        <div className="flex gap-2 max-md:w-full max-md:*:flex-1">
          {onSilence && !alert.silenced && (
            <Button small onClick={() => onSilence(alert)}>
              <LuBellOff aria-hidden />
              Silence
            </Button>
          )}
          {!alert.acknowledgedAt && (
            <Button
              small
              variant="primary"
              disabled={acknowledge.isPending}
              onClick={() => acknowledge.mutate(alert.id)}
            >
              <LuCheck aria-hidden />
              Acknowledge
            </Button>
          )}
        </div>
      )}
    </li>
  );
};

type AlertsCardProps = {
  title: string;
  query: AlertsQuery;
  nothing: string;
  onSilence?: (alert: AlertDto) => void;
};

export const AlertsCard: FC<AlertsCardProps> = ({ title, query, nothing, onSilence }) => {
  const alerts = useAlerts(query);
  const rows = alerts.data?.pages.flatMap(({ items }) => items) ?? [];
  return (
    <Card title={title} note={alerts.data?.pages.at(-1)?.total}>
      <Loaded of={alerts} empty={rows.length === 0 && nothing}>
        <ul>
          {rows.map((alert) => (
            <Row key={alert.id} alert={alert} onSilence={onSilence} />
          ))}
        </ul>
        {alerts.hasNextPage && (
          <div className="border-t border-divider p-3 text-center">
            <Button
              small
              disabled={alerts.isFetchingNextPage}
              onClick={() => void alerts.fetchNextPage()}
            >
              Show More
            </Button>
          </div>
        )}
      </Loaded>
    </Card>
  );
};
