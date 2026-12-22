import type { FC } from "react";

/** What went wrong, read out by screen readers when it appears. */
export const Problem: FC<{ text: string | null | undefined }> = ({ text }) => (
  <p role="alert" className="text-[13px] text-down-fg first-letter:uppercase empty:hidden">
    {text}
  </p>
);
