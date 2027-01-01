import type { Topic } from "@web/hooks/RefreshScope";
import { useFetch } from "@web/hooks/useFetch";

type Page<T> = { items: T[]; total: number };

function nextOffset<T>(pages: Page<T>[]): number | undefined {
  const last = pages.at(-1);
  const loaded = pages.reduce((sum, page) => sum + page.items.length, 0);
  return last && last.items.length > 0 && loaded < last.total ? loaded : undefined;
}

/** Refresh loaded pages from the start so new rows do not shift page boundaries. */
export function usePages<T>(
  topic: Topic,
  filters: object,
  read: (offset: number, signal: AbortSignal) => Promise<Page<T>>,
  pollMs: number
) {
  const result = useFetch(
    async (signal, previous: Page<T>[] | undefined) => {
      const pages = [await read(0, signal)];
      for (let count = 1; count < (previous?.length ?? 0); count += 1) {
        const offset = nextOffset(pages);
        if (offset === undefined) break;
        pages.push(await read(offset, signal));
      }
      return pages;
    },
    { key: [filters], topic, pollMs }
  );
  return {
    ...result,
    data: result.data && { pages: result.data },
    hasNextPage: result.data && nextOffset(result.data) !== undefined,
    isFetchingNextPage: result.isExtending,
    fetchNextPage: () =>
      result.extend(async (signal, previous) => {
        if (!previous) return [await read(0, signal)];
        const offset = nextOffset(previous);
        return offset === undefined ? previous : [...previous, await read(offset, signal)];
      }),
  };
}
