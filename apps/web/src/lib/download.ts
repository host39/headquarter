/** Saves `text` as a file on the person's device. */
export function download(name: string, type: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/**
 * A CSV cell. A formula sign at the start, or after a semicolon, tab or line break, where some
 * spreadsheets split a line, gets a quote, so they do not run what devices sent.
 */
function cell(value: string): string {
  const safe = value.replace(/^(?=[=+\-@\t\r])|(?<=[;\t\r\n]"*)(?=[=+\-@])/g, "'");
  return /[",\n\r]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

export function toCsv(rows: string[][]): string {
  return `${rows.map((row) => row.map(cell).join(",")).join("\r\n")}\r\n`;
}

/**
 * `text` with line breaks, tabs and other control characters written out, so a value of a text
 * file stays in its place and cannot look like a line of its own.
 */
export function oneLine(text: string): string {
  return text.replace(
    /[\p{Cc}\u2028\u2029]/gu,
    (control) => `[U+${control.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`
  );
}

/** `headquarter-devices-2026-12-19.csv` */
export function fileName(what: string, extension: string): string {
  return `headquarter-${what}-${new Date().toISOString().slice(0, 10)}.${extension}`;
}
