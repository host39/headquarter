import type { DeviceDto } from "@headquarter/contracts";
import { OutcomePill } from "@web/components/Activity/OutcomePill";
import { Card } from "@web/components/Card/Card";
import { Choice } from "@web/components/Menu/Menu";
import { Loaded } from "@web/components/Suspense/Loaded";
import { type Change, changeText, tell } from "@web/lib/activity";
import { startOfDay, when } from "@web/lib/time";
import path from "@web/routes/path";
import { type FC, useState } from "react";
import { Link } from "react-router-dom";

const SHOWN = 5;
const TIMES = { today: "Today", week: "This Week" };

type ChangesCardProps = {
  /** The query `changes` came from. */
  of: Parameters<typeof Loaded>[0]["of"];
  changes: Change[];
  devices: DeviceDto[];
};

export const ChangesCard: FC<ChangesCardProps> = ({ of, changes, devices }) => {
  const [time, setTime] = useState<keyof typeof TIMES>("week");
  const today = startOfDay(Date.now());
  const shown = changes
    .filter(({ entry }) => time === "week" || Date.parse(entry.at) >= today)
    .slice(0, SHOWN);
  return (
    <Card
      title="Recent Changes"
      actions={<Choice label="Time" value={time} options={TIMES} onChange={setTime} />}
    >
      <Loaded of={of} empty={shown.length === 0 && "No Changes Yet"}>
        <ul>
          {shown.map(({ id, capability, input, entry }) => (
            <li key={id} className="border-b border-divider px-4 py-(--row)">
              <p className="flex items-center justify-between gap-2 font-medium">
                <span className="truncate">
                  {devices.find((device) => device.id === entry.deviceId)?.name ??
                    "Archived Device"}
                </span>
                <OutcomePill outcome={tell(entry, String).outcome} />
              </p>
              <p className="text-[13px] break-words">{changeText(capability, input)}</p>
              <p className="text-xs text-muted">{when(entry.at)}</p>
            </li>
          ))}
        </ul>
      </Loaded>
      <p className="px-4 py-2.5">
        <Link to={path.activity} className="text-link">
          View All Activity
        </Link>
      </p>
    </Card>
  );
};
