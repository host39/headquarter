import type { PublicApp } from "@web/model";
import { useState } from "react";

// A bundled picker, independent of the records visible to a particular user.
const library = new Map([
  ["milestones", "Milestones"],
  ["habits", "Habits"],
  ["wikilab", "Wikilab"],
  ["rolodex", "Rolodex"],
  ["beats", "Beats"],
  ["copilot", "Copilot"],
  ["immich", "Immich"],
  ["nextcloud", "Nextcloud"],
  ["jellyfin", "Jellyfin"],
  ["home-assistant", "Home Assistant"],
  ["adguard-home", "AdGuard Home"],
  ["forgejo", "Forgejo"],
  ["grafana", "Grafana"],
  ["paperless-ngx", "Paperless-ngx"],
  ["uptime-kuma", "Uptime Kuma"],
  ["vaultwarden", "Vaultwarden"],
]);

type IconChoice = Pick<PublicApp, "icon" | "name">;

export function AppIcon({ app, size }: { app: IconChoice; size: number }) {
  const [failed, setFailed] = useState("");
  const source = library.has(app.icon)
    ? `/icons/${app.icon}.svg`
    : /^data:image\/(png|svg\+xml);base64,/.test(app.icon)
      ? app.icon
      : "";
  if (!source || source === failed) {
    return (
      <span
        className="app-letter"
        aria-hidden="true"
        style={{ width: size, height: size, fontSize: size / 2 }}
      >
        {Array.from(app.name.trim())[0]?.toUpperCase() || "A"}
      </span>
    );
  }
  return (
    <img
      className="app-icon"
      src={source}
      width={size}
      height={size}
      alt=""
      onError={() => setFailed(source)}
    />
  );
}

export function IconPicker({ app, choose }: { app: IconChoice; choose: (icon: string) => void }) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const uploaded = app.icon.startsWith("data:");
  const title = library.get(app.icon) ?? (uploaded ? "Uploaded Icon" : "Letter Tile");

  function select(icon: string) {
    setError("");
    setOpen(false);
    choose(icon);
  }

  function upload(file: File) {
    if (!["image/png", "image/svg+xml"].includes(file.type) || file.size > 96 * 1024) {
      setError("Choose a PNG or SVG up to 96 KB.");
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => setError("Could not read this file.");
    reader.onload = () => {
      // Only decode through the image element. Never insert uploaded markup in the DOM.
      const image = new Image();
      image.onload = () => select(image.src);
      image.onerror = () => setError("This image could not be displayed.");
      image.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  }

  return (
    <fieldset className="icon-picker">
      <legend>Icon</legend>
      <div className="row icon-choice">
        <AppIcon app={app} size={40} />
        <div>
          <strong>{title}</strong>
          {library.has(app.icon) && <small>Built-in Icon</small>}
        </div>
        <label className="btn small upload-icon">
          Upload
          <input
            type="file"
            accept="image/svg+xml,image/png"
            onChange={(event) => {
              const file = event.target.files?.[0];
              if (file) upload(file);
              event.target.value = "";
            }}
          />
        </label>
        <button
          type="button"
          className="btn small"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          Change
        </button>
      </div>
      {error && (
        <p role="alert" className="danger">
          {error}
        </p>
      )}
      {open && (
        <div className="icon-options">
          {[["", "Letter Tile"], ...library].map(([icon, name]) => (
            <button
              key={icon}
              type="button"
              aria-label={name}
              aria-pressed={icon === app.icon}
              title={name}
              onClick={() => select(icon)}
            >
              <AppIcon app={{ icon, name: app.name }} size={32} />
            </button>
          ))}
        </div>
      )}
    </fieldset>
  );
}
