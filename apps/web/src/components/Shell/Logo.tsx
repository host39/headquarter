import path from "@web/routes/path";
import type { FC } from "react";
import { Link } from "react-router-dom";

export const Logo: FC = () => (
  <Link to={path.home} className="inline-flex items-center gap-2.5 rounded-lg">
    <img src="/favicon.svg" alt="" className="size-7.5" />
    <span className="font-heading text-xl font-semibold tracking-tight">Headquarter</span>
  </Link>
);

export const Avatar: FC<{ letters: string }> = ({ letters }) => (
  <span
    aria-hidden
    className="inline-flex size-7.5 shrink-0 items-center justify-center rounded-full bg-[#23303a] text-xs font-semibold text-[#f7f5f0]"
  >
    {letters}
  </span>
);
