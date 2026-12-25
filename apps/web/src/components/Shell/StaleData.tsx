import { useDevices } from "@web/hooks/data";
import { ago } from "@web/lib/time";
import { type FC, useEffect, useState } from "react";

/** Older than this, what the screens show is no longer "now". */
const STALE_MS = 2 * 60_000;
const TICK_MS = 10_000;

/** Says on every screen how old the data is once the hub has not answered for a while. */
export const StaleData: FC = () => {
  const { dataUpdatedAt } = useDevices();
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), TICK_MS);
    return () => clearInterval(timer);
  }, []);
  // Age, not failed requests: nothing is asked while the browser is offline.
  if (dataUpdatedAt === 0 || now - dataUpdatedAt < STALE_MS) return null;
  return (
    <p role="alert" className="mb-4 rounded-lg border border-line bg-surface px-4 py-3">
      Last updated {ago(dataUpdatedAt, now)}. What you see may have changed since.
    </p>
  );
};
