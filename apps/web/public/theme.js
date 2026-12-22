// Applies the stored appearance before the first paint (src/lib/appearance.ts owns it). A file
// and not an inline script, so the Content-Security-Policy can stay strict.
try {
  const root = document.documentElement;
  const scheme = localStorage.getItem("headquarter.theme");
  if (scheme === "light" || scheme === "dark") root.style.colorScheme = scheme;
  const accent = localStorage.getItem("headquarter.accent");
  if (accent) root.dataset.accent = accent;
  const density = localStorage.getItem("headquarter.density");
  if (density) root.dataset.density = density;
} catch {
  // Storage is blocked: the defaults apply.
}
