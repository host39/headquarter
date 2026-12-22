import { type FC, useEffect, useState } from "react";
import { LuLoaderCircle } from "react-icons/lu";

/** Shows only after a moment, so quick answers do not flash. */
export const DefaultLoading: FC = () => {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setShown(true), 300);
    return () => clearTimeout(timer);
  }, []);
  return (
    <div role="status" className="flex min-h-24 items-center justify-center text-muted">
      {shown && (
        <>
          <LuLoaderCircle aria-hidden className="mr-2 animate-spin" />
          Loading
        </>
      )}
    </div>
  );
};
