const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

const clock = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
const seconds = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});
const weekday = new Intl.DateTimeFormat("en", { weekday: "short" });
const long = new Intl.DateTimeFormat("en", { weekday: "long", month: "long", day: "numeric" });
const monthDay = new Intl.DateTimeFormat("en", { month: "short", day: "numeric" });
const full = new Intl.DateTimeFormat("en", { year: "numeric", month: "short", day: "numeric" });

export const toClock = (time: string | number | Date) => clock.format(new Date(time));
export const toSeconds = (time: string | number | Date) => seconds.format(new Date(time));
export const toMonthDay = (time: string | number | Date) => monthDay.format(new Date(time));
export const toLongDate = (time: Date) => long.format(time);

/** The start of the person's day, `days` days ago. */
export function startOfDay(now: number, days = 0): number {
  const date = new Date(now);
  date.setHours(0, 0, 0, 0);
  date.setDate(date.getDate() - days);
  return date.getTime();
}

/** `Today, 15:42`, `Yesterday, 23:10`, `Mon, 18:20`, `Dec 2` or `Dec 2, 2025`. */
export function when(time: string | number, now = Date.now()): string {
  const at = new Date(time).getTime();
  if (at >= startOfDay(now) && at < startOfDay(now, -1)) return `Today, ${toClock(at)}`;
  if (at >= startOfDay(now, 1) && at < now) return `Yesterday, ${toClock(at)}`;
  if (at >= startOfDay(now, 6) && at < now) return `${weekday.format(at)}, ${toClock(at)}`;
  const sameYear = new Date(at).getFullYear() === new Date(now).getFullYear();
  return (sameYear ? monthDay : full).format(at);
}

/** `Now`, `3 min ago`, `2 hours ago`, and from yesterday on what `when` says. */
export function ago(time: string | number, now = Date.now()): string {
  const passed = now - new Date(time).getTime();
  if (passed < MINUTE) return "Now";
  if (passed < HOUR) return `${Math.floor(passed / MINUTE)} min ago`;
  if (new Date(time).getTime() >= startOfDay(now)) {
    const hours = Math.floor(passed / HOUR);
    return `${hours} ${hours === 1 ? "hour" : "hours"} ago`;
  }
  return when(time, now);
}

/** A number of seconds as its largest unit: `41 Days`, `3 Hours`, `12 Minutes`. */
export function duration(total: number): string {
  const units = [
    ["Day", 86_400],
    ["Hour", 3_600],
    ["Minute", 60],
  ] as const;
  const [name, size] = units.find(([, size]) => total >= size) ?? units[2];
  const count = Math.max(1, Math.floor(total / size));
  return `${count.toLocaleString()} ${name}${count === 1 ? "" : "s"}`;
}
