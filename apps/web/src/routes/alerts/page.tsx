import type { AlertDto } from "@headquarter/contracts";
import { isAdministrator, useUser } from "@web/auth/session";
import { ChannelsCard, RulesCard, SilencesCard } from "@web/components/Alerts/AlertSettings";
import { AlertsCard } from "@web/components/Alerts/AlertsCard";
import { SilenceDialog } from "@web/components/Alerts/SilenceDialog";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { useRowKeys } from "@web/lib/shortcuts";
import { type FC, useState } from "react";

const OPEN = { open: true };
const ENDED = { open: false };

const AlertsPage: FC = () => {
  const administrator = isAdministrator(useUser());
  const [silencing, setSilencing] = useState<Partial<AlertDto>>();
  useRowKeys();
  return (
    <>
      <PageHeader
        title="Alerts"
        note={administrator ? "What is wrong on the devices" : "What is wrong on your devices"}
      />
      <div
        className={
          administrator
            ? "grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]"
            : "grid max-w-5xl"
        }
      >
        <div className="grid min-w-0 gap-5">
          <AlertsCard
            title="Open"
            query={OPEN}
            nothing="No Open Alerts"
            onSilence={administrator ? setSilencing : undefined}
          />
          <AlertsCard title="Last 90 Days" query={ENDED} nothing="No Alert Has Ended Yet" />
        </div>
        {administrator && (
          <div className="grid min-w-0 gap-5">
            <ChannelsCard />
            <SilencesCard onSilence={() => setSilencing({})} />
            <RulesCard />
          </div>
        )}
      </div>
      {silencing && (
        <SilenceDialog
          deviceId={silencing.deviceId}
          rule={silencing.rule}
          onClose={() => setSilencing(undefined)}
        />
      )}
    </>
  );
};

export default AlertsPage;
