import { type FC, useSyncExternalStore } from "react";

type Notice = { id: number; text: string };

const SHOWN_MS = 5000;

const listeners = new Set<() => void>();
let notices: Notice[] = [];
let count = 0;

function change(next: Notice[]): void {
  notices = next;
  for (const listener of listeners) listener();
}

/** Tells the person something for a few seconds. */
export function notify(text: string): void {
  count += 1;
  const id = count;
  change([...notices.filter((notice) => notice.text !== text), { id, text }]);
  setTimeout(() => change(notices.filter((notice) => notice.id !== id)), SHOWN_MS);
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export const Notices: FC = () => {
  const shown = useSyncExternalStore(subscribe, () => notices);
  return (
    <div
      role="status"
      className="pointer-events-none fixed inset-x-0 bottom-24 z-20 flex flex-col items-center gap-2 px-4 md:bottom-8"
    >
      {shown.map((notice) => (
        <p
          key={notice.id}
          className="max-w-full rounded-lg bg-fg px-4 py-2 break-words text-canvas shadow-lg"
        >
          {notice.text}
        </p>
      ))}
    </div>
  );
};
