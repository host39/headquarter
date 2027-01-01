import type { DeviceDto } from "@headquarter/contracts";
import { LuExternalLink } from "react-icons/lu";

export function PalladiumLink({ device }: { device: DeviceDto }) {
  const url = device.palladium?.browserUrl;
  if (!device.online || !url) return null;
  return (
    <a
      href={url}
      target="_blank"
      rel="noopener noreferrer"
      referrerPolicy="no-referrer"
      className="inline-flex h-11 items-center gap-2 rounded-lg border border-line bg-surface px-3 text-sm font-medium whitespace-nowrap hover:bg-neutral-tint md:h-[30px]"
    >
      Open Palladium
      <LuExternalLink aria-hidden />
    </a>
  );
}
