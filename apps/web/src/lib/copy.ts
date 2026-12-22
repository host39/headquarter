import { notify } from "@web/components/Shell/Notices";

/** Copies `text` and says so. Browsers only allow it over HTTPS or on this machine. */
export async function copy(text: string, said = "Copied"): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    notify(said);
  } catch {
    notify(`This browser cannot copy here: ${text}`);
  }
}
