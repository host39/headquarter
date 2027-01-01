import type { AppDto } from "@headquarter/contracts";
import { fetchIcon } from "@web/api/apps";
import { useToken } from "@web/auth/session";
import { Pill } from "@web/components/Pill";
import { useFetch } from "@web/hooks/useFetch";
import { type FC, useEffect, useState } from "react";

type AppIconProps = {
  app: Pick<AppDto, "name" | "icon" | "iconUrl">;
  className?: string;
  publicIcon?: boolean;
  /** Says so when the icon the apps file names cannot be shown. */
  warn?: boolean;
};

/** The address of an icon file the hub serves, which an `<img>` cannot ask for with a session. */
function useIconFile(path: string | null, publicIcon: boolean) {
  const session = useToken();
  const { data, isError } = useFetch(
    (signal) =>
      fetchIcon(
        path ?? "",
        publicIcon || session === null ? { anonymous: true, signal } : { session, signal }
      ),
    {
      key: [path, publicIcon],
      enabled: path !== null && (publicIcon || session !== null),
      freshMs: Number.POSITIVE_INFINITY,
    }
  );
  const [file, setFile] = useState<{ data: Blob; url: string }>();
  useEffect(() => {
    if (!data) return;
    const next = URL.createObjectURL(data);
    setFile({ data, url: next });
    return () => URL.revokeObjectURL(next);
  }, [data]);
  return { url: data && data === file?.data ? file.url : undefined, missing: isError };
}

/** An app's icon, or the first letter of its name while there is none. */
export const AppIcon: FC<AppIconProps> = ({
  app,
  className = "size-8",
  publicIcon = false,
  warn,
}) => {
  const file = useIconFile(app.iconUrl, publicIcon);
  const [failed, setFailed] = useState<string>();
  const source = app.iconUrl ? file.url : app.icon && `/app-icons/${app.icon}.svg`;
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
    <>
      <span
        aria-hidden
        className={`inline-flex shrink-0 items-center justify-center rounded-[22%] bg-accent-tint font-heading font-semibold text-accent-hover ${className}`}
      >
        {[...app.name][0]?.toUpperCase()}
      </span>
      {warn && (file.missing || source) && (
        <span className="order-last flex">
          <Pill tone="degraded">Icon Not Found</Pill>
        </span>
      )}
    </>
  );
};
