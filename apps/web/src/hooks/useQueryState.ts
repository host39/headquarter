import { useSearchParams } from "react-router-dom";

/**
 * Filters kept in the address, so a view can be linked and Back returns to it. An empty value
 * leaves it.
 */
export function useQueryState() {
  const [params, setParams] = useSearchParams();
  const get = (name: string) => params.get(name) ?? "";
  const set = (changes: Record<string, string>) =>
    setParams(
      (now) => {
        const next = new URLSearchParams(now);
        for (const [name, value] of Object.entries(changes)) {
          if (value) next.set(name, value);
          else next.delete(name);
        }
        return next;
      },
      { replace: true }
    );
  return { get, set };
}
