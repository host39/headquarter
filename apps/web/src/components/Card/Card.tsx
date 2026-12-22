import type { FC, ReactNode } from "react";

type CardProps = {
  title: string;
  /** Next to the title, such as a count. */
  note?: ReactNode;
  actions?: ReactNode;
  /** Side cards have a slimmer header and padded content. */
  padded?: boolean;
  className?: string;
  children: ReactNode;
};

export const Card: FC<CardProps> = ({ title, note, actions, padded, className = "", children }) => (
  <section className={`card min-w-0 ${className}`}>
    <header className={padded ? "flex items-center gap-3 px-4 pt-3.5 pb-1.5" : "card-header"}>
      <h2 className="section-heading">{title}</h2>
      {note !== undefined && <span className="text-[13px] text-muted">{note}</span>}
      {actions && (
        <div className="ml-auto flex flex-wrap items-center justify-end gap-1.5">{actions}</div>
      )}
    </header>
    {padded ? <div className="px-4 pb-2">{children}</div> : children}
  </section>
);

/** A name on the left and its value on the right. */
export const Fact: FC<{ name: string; children: ReactNode }> = ({ name, children }) => (
  <div className="list-row justify-between text-[13px]">
    <span className="text-muted">{name}</span>
    <span className="min-w-0 text-right break-words">{children}</span>
  </div>
);
