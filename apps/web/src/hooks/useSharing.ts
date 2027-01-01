import type { UpdateSharingRequest } from "@headquarter/contracts";
import { fetchSharing, updateSharing } from "@web/api/devices";
import { useChange } from "@web/hooks/useChange";
import { useFetch } from "@web/hooks/useFetch";

/** What a device shares, which changes it takes and how often it reports. */
export function useSharing(id: string) {
  return useFetch((signal) => fetchSharing(id, signal), { key: [id], topic: "devices" });
}

export function useSaveSharing(id: string) {
  return useChange(
    (changes: UpdateSharingRequest) => updateSharing(id, changes),
    ["devices", "activity", "commands"]
  );
}
