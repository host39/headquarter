/** `1 device`, `3 devices`. */
export function count(number: number, one: string, many = `${one}s`): string {
  return `${number.toLocaleString()} ${number === 1 ? one : many}`;
}

export function initials(name: string): string {
  const words = name.trim().split(/\s+/);
  const letters = [words[0], words.length > 1 ? words.at(-1) : undefined];
  return letters
    .map((word) => [...(word ?? "")][0] ?? "")
    .join("")
    .toUpperCase();
}

/** Megabytes as `820 MB` or `1.8 GB`. */
export function size(megabytes: number): string {
  if (megabytes < 1024) return `${megabytes} MB`;
  return `${(megabytes / 1024).toFixed(1)} GB`;
}

/** `photos.lab.home` of `https://photos.lab.home/`. */
export function hostOf(address: string): string {
  return address.replace(/^https?:\/\//, "").replace(/\/$/, "");
}
