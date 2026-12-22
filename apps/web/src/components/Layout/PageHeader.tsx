import { PageTitle } from "@web/components/Layout/PageTitle";
import type { FC, ReactNode } from "react";
import { LuChevronLeft } from "react-icons/lu";
import { Link } from "react-router-dom";

type PageHeaderProps = {
  title: string;
  /** The line above the title. */
  note?: ReactNode;
  back?: { to: string; name: string };
  actions?: ReactNode;
};

export const PageHeader: FC<PageHeaderProps> = ({ title, note, back, actions }) => (
  <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
    <PageTitle page={title} />
    <div className="min-w-0">
      {back && <BackLink {...back} />}
      {note && <p className="text-[13px] text-muted">{note}</p>}
      <h1 className="page-heading break-words">{title}</h1>
    </div>
    {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
  </header>
);

export const BackLink: FC<{ to: string; name: string }> = ({ to, name }) => (
  <Link
    to={to}
    className="inline-flex min-h-8 items-center gap-1.5 text-[13px] text-accent hover:text-accent-hover"
  >
    <LuChevronLeft aria-hidden />
    {name}
  </Link>
);
