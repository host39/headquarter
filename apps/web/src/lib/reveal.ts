/**
 * Characters nobody sees that change how text reads: direction marks, embeddings, overrides and
 * isolates, zero width spaces and joiners between words. The two joiners that scripts and emoji
 * need stay.
 */
const HIDDEN =
  /[\u00ad\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0\u{e0000}-\u{e007f}]/gu;

/**
 * A string with every such character written out, as `[U+202E]`; in an object, the names too, as
 * devices name their disks and sensors. Other values pass through.
 */
export function reveal(value: unknown): unknown {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return Object.fromEntries(Object.entries(value).map(([name, held]) => [reveal(name), held]));
  }
  if (typeof value !== "string") return value;
  return value.replace(
    HIDDEN,
    (hidden) => `[U+${hidden.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")}]`
  );
}
