import type { UpdateSharingRequest } from "@headquarter/contracts";
import { useQuery } from "@tanstack/react-query";
import { fetchSharing, updateSharing } from "@web/api/devices";
import { useChange } from "@web/hooks/useChange";

/** What a device shares, which changes it takes and how often it reports. */
export function useSharing(id: string) {
  return useQuery({ queryKey: ["devices", id, "sharing"], queryFn: () => fetchSharing(id) });
}

export function useSaveSharing(id: string) {
  return useChange(
    (changes: UpdateSharingRequest) => updateSharing(id, changes),
    ["devices", "activity", "commands"]
  );
}
