export function inactive(event: KeyboardEvent) {
  return Boolean(
    event.defaultPrevented ||
      event.ctrlKey ||
      event.metaKey ||
      event.altKey ||
      document.querySelector("dialog[open]") ||
      (event.target instanceof Element &&
        event.target.closest("input,select,textarea,[contenteditable]"))
  );
}
export function nextIndex(index: number, length: number, forward: boolean) {
  if (index < 0) return forward ? 0 : length - 1;
  return (index + (forward ? 1 : -1) + length) % length;
}
