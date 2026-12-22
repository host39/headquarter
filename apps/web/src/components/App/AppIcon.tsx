import type { AppDto } from "@headquarter/contracts";
import { useQuery } from "@tanstack/react-query";
import { fetchIcon } from "@web/api/apps";
import { type FC, useEffect, useState } from "react";

type AppIconProps = { app: Pick<AppDto, "name" | "icon" | "iconUrl">; className?: string };

/** The address of an icon file the hub serves, which an `<img>` cannot ask for with a session. */
function useIconFile(path: string | null): string | undefined {
  const { data } = useQuery({
    queryKey: ["app-icon", path],
    queryFn: () => fetchIcon(path ?? ""),
    enabled: path !== null,
    staleTime: Number.POSITIVE_INFINITY,
  });
  const [url, setUrl] = useState<string>();
  useEffect(() => {
    if (!data) return;
    const next = URL.createObjectURL(data);
    setUrl(next);
    return () => URL.revokeObjectURL(next);
  }, [data]);
  return url;
}

/** An app's icon, or the first letter of its name while there is none. */
export const AppIcon: FC<AppIconProps> = ({ app, className = "size-8" }) => {
  const file = useIconFile(app.iconUrl);
  const [failed, setFailed] = useState<string>();
  const source = app.iconUrl ? file : app.icon && `/app-icons/${app.icon}.svg`;
  if (source && failed !== source) {
    return (
      <img
        src={source}
        alt=""
        className={`shrink-0 object-contain ${className}`}
        onError={() => setFailed(source)}
      />
    );
  }
  return (
    <span
      aria-hidden
      className={`inline-flex shrink-0 items-center justify-center rounded-[22%] bg-accent-tint font-heading font-semibold text-accent-hover ${className}`}
    >
      {[...app.name][0]?.toUpperCase()}
    </span>
  );
};
