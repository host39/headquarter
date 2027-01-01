import { useEffect, useEffectEvent } from "react";

/** Refresh visible screens and resume when the browser returns online. */
export function usePoll(
  refresh: (interval: boolean) => void,
  enabled: boolean,
  everyMs: number | false
) {
  const tick = useEffectEvent((interval: boolean) => {
    if (navigator.onLine && document.visibilityState === "visible") refresh(interval);
  });

  useEffect(() => {
    if (!enabled) return;
    const resume = () => tick(false);
    const timer = everyMs && window.setInterval(() => tick(true), everyMs);
    window.addEventListener("online", resume);
    document.addEventListener("visibilitychange", resume);
    return () => {
      if (timer !== false) window.clearInterval(timer);
      window.removeEventListener("online", resume);
      document.removeEventListener("visibilitychange", resume);
    };
  }, [enabled, everyMs]);
}
