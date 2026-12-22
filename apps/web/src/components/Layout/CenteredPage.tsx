import type { FC, ReactNode } from "react";

export const CenteredPage: FC<{ children: ReactNode }> = ({ children }) => (
  <div className="flex min-h-[80dvh] items-center justify-center px-4">
    <div className="w-full max-w-md text-center">{children}</div>
  </div>
);
