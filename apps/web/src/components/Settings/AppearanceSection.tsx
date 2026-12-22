import { Card } from "@web/components/Card/Card";
import { Segmented, Setting } from "@web/components/Form/Controls";
import { ACCENTS, type Appearance, setAppearance, useAppearance } from "@web/lib/appearance";
import type { FC } from "react";

const THEMES = { light: "Light", dark: "Dark", system: "System" };
const DENSITIES = { comfortable: "Comfortable", compact: "Compact" };

const ACCENT_NAMES: Record<Appearance["accent"], string> = {
  slate: "HQ Slate (Default)",
  teal: "Teal",
  green: "Green",
  plum: "Plum",
  rust: "Rust",
  graphite: "Graphite",
};

export const AppearanceSection: FC = () => {
  const { theme, accent, density } = useAppearance();
  return (
    <Card title="Appearance" note="On This Browser" padded className="max-w-2xl">
      <Setting name="Theme">
        <Segmented
          label="Theme"
          value={theme}
          options={THEMES}
          onChange={(next) => setAppearance({ theme: next })}
        />
      </Setting>
      <Setting name="Accent Colour" note={ACCENT_NAMES[accent]}>
        <fieldset className="flex flex-wrap gap-2">
          <legend className="sr-only">Accent Colour</legend>
          {ACCENTS.map((choice) => (
            <label
              key={choice}
              data-accent={choice}
              className="relative inline-flex size-9 items-center justify-center rounded-full has-checked:ring-2 has-checked:ring-accent has-focus-visible:outline-2 has-focus-visible:outline-offset-4 has-focus-visible:outline-accent"
            >
              <input
                type="radio"
                name="accent"
                className="sr-only"
                aria-label={ACCENT_NAMES[choice]}
                checked={choice === accent}
                onChange={() => setAppearance({ accent: choice })}
              />
              <span aria-hidden className="size-7.5 rounded-full bg-accent" />
            </label>
          ))}
        </fieldset>
      </Setting>
      <Setting name="Density">
        <Segmented
          label="Density"
          value={density}
          options={DENSITIES}
          onChange={(next) => setAppearance({ density: next })}
        />
      </Setting>
    </Card>
  );
};
