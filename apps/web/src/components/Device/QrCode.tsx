import type { FC } from "react";
import { encode } from "uqr";

/** A QR code, dark on light in both themes, since many cameras do not read the reverse. */
export const QrCode: FC<{ label: string; text: string }> = ({ label, text }) => {
  const { data, size } = encode(text, { border: 2 });
  const dark = data
    .flatMap((row, y) => row.map((on, x) => (on ? `M${x} ${y}h1v1h-1z` : "")))
    .join("");
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className="size-44 rounded-lg bg-white"
    >
      <path d={dark} fill="black" />
    </svg>
  );
};
