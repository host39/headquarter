import { describe } from "@web/api/client";
import { Button } from "@web/components/Button/Button";
import { DefaultLoading } from "@web/components/Suspense/DefaultLoading";
import type { FC, ReactNode } from "react";

type LoadedProps = {
  /** A query of React Query. */
  of: { isPending: boolean; error: unknown; data: unknown; refetch: () => unknown };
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
      <div role="alert" className="px-4 py-10 text-center text-muted">
        <p>{describe(of.error)}</p>
        <Button className="mt-4" onClick={() => void of.refetch()}>
          Try Again
        </Button>
      </div>
    );
  }
  if (empty) return <div className="px-4 py-10 text-center text-muted">{empty}</div>;
  return children;
};
