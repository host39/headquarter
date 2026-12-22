import { describe } from "@web/api/client";
import { DefaultLoading } from "@web/components/Suspense/DefaultLoading";
import type { FC, ReactNode } from "react";

type LoadedProps = {
  /** A query of React Query. */
  of: { isPending: boolean; error: unknown; data: unknown };
  /** Shown in place of `children` when there is nothing. */
  empty?: ReactNode;
  children: ReactNode;
};

/** Loading, a failure, emptiness, or the content. */
export const Loaded: FC<LoadedProps> = ({ of, empty, children }) => {
  if (of.isPending) return <DefaultLoading />;
  // Content from an earlier load stays on the screen while the server cannot be reached.
  if (of.error && of.data === undefined) {
    return (
      <p role="alert" className="px-4 py-10 text-center text-muted">
        {describe(of.error)}
      </p>
    );
  }
  if (empty) return <div className="px-4 py-10 text-center text-muted">{empty}</div>;
  return children;
};
