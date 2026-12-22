/** Saves `text` as a file on the person's device. */
export function download(name: string, type: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** A CSV cell. A leading formula sign gets a quote, so spreadsheets do not run what devices sent. */
function cell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

export function toCsv(rows: string[][]): string {
  return `${rows.map((row) => row.map(cell).join(",")).join("\r\n")}\r\n`;
}

/** `headquarter-devices-2026-12-19.csv` */
export function fileName(what: string, extension: string): string {
  return `headquarter-${what}-${new Date().toISOString().slice(0, 10)}.${extension}`;
}
