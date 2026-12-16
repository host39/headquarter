import { inactive, nextIndex } from "@web/keyboard";
import type { Device } from "@web/model";
import { usePortal } from "@web/portal";
import { type RefObject, useEffect } from "react";
import { useNavigate } from "react-router-dom";

export function canCopy(device: Device) {
  return (
    !device.kind.startsWith("Android") &&
    device.status !== "Pending Approval" &&
    device.network.length > 0
  );
}
export function command(device: Device) {
  return `ssh ${device.network[0].address}`;
}

export function useDeviceKeys(
  rows: Device[],
  selected?: Device,
  filter?: RefObject<HTMLInputElement | null>
) {
  const { review, copy } = usePortal();
  const navigate = useNavigate();
  useEffect(() => {
    function select(forward: boolean) {
      const index = selected ? rows.indexOf(selected) : -1;
      const next = rows[nextIndex(index, rows.length, forward)];
      if (!next) return;
      if (!filter) return navigate(`/devices/${next.id}`);
      document.getElementById(`device-${next.id}`)?.focus();
    }
    function act(key: string, device: Device) {
      if (key === "c" && canCopy(device)) copy(command(device));
      if (key === "a" || key === "r") review(device, key === "a");
      if (key === "n" && device.writable && device.kind === "OpenWrt Router")
        navigate(`/devices/${device.id}/host-entries?add=host`);
    }
    function shortcut(event: KeyboardEvent) {
      if (inactive(event)) return;
      const key = event.key.toLowerCase();
      if (key === "f" && filter) {
        event.preventDefault();
        filter.current?.focus();
      }
      if (["j", "k"].includes(key)) select(key === "j");
      if (selected) act(key, selected);
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [copy, review, navigate, rows, selected, filter]);
}
