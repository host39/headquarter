import { useQuery } from "@tanstack/react-query";
import { fetchLogStorage } from "@web/api/logs";
import { Card, Fact } from "@web/components/Card/Card";
import { Loaded } from "@web/components/Suspense/Loaded";
import { Meter } from "@web/components/Table/Meter";
import { count, size } from "@web/lib/text";
import type { FC } from "react";

/** How long the hub keeps things. The server's configuration sets it. */
export const HistorySection: FC = () => {
  const storage = useQuery({ queryKey: ["log-storage"], queryFn: fetchLogStorage });
  const { data } = storage;
  return (
    <Card title="Logs" padded className="max-w-2xl">
      <Loaded of={storage}>
        {data && (
          <>
            <Fact name="Log Storage">{data.enabled ? "On" : "Off"}</Fact>
            <Fact name="Default Log Retention">{count(data.defaultDays, "Day")}</Fact>
            <Fact name="Storage Cap">{size(data.capMb)}</Fact>
            {data.usedMb !== null && (
              <Fact name="Storage Used">
                <span className="inline-flex items-center gap-3">
                  {size(data.usedMb)}
                  <Meter
                    value={(data.usedMb / Math.max(1, data.capMb)) * 100}
                    warn={data.usedMb >= data.capMb * 0.9}
                  />
                </span>
              </Fact>
            )}
            <p className="py-3 text-[13px] text-muted">
              The server's configuration sets these. Owners choose how long each source and field is
              kept on the Logs and Permissions tabs of a device.
            </p>
          </>
        )}
      </Loaded>
    </Card>
  );
};
