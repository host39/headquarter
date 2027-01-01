import { describe } from "@web/api/client";
import { Button, ButtonLink } from "@web/components/Button/Button";
import { useAppPins } from "@web/features/app-pins/context";
import path from "@web/routes/path";
import type { FC } from "react";

export const appPinSettings = `${path.settings}/account`;

export const PinNotice: FC = () => {
  const { view, session } = useAppPins();
  if (view.kind === "error") {
    return (
      <div
        className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted"
        role="status"
      >
        <p>{describe(view.error)}</p>
        <Button small onClick={() => session?.refresh()}>
          Try Again
        </Button>
      </div>
    );
  }
  if (view.kind !== "locked" && view.kind !== "staged") return null;
  return (
    <div
      className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted"
      role="status"
    >
      <p>
        {view.kind === "locked"
          ? "Your encrypted pins are locked in this browser."
          : "Finish encrypting your app pins."}
      </p>
      <ButtonLink small to={appPinSettings}>
        {view.kind === "locked" ? "Unlock App Pins" : "Finish Encryption"}
      </ButtonLink>
    </div>
  );
};
