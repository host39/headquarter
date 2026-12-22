import { PageTitle } from "@web/components/Layout/PageTitle";
import { Logo } from "@web/components/Shell/Logo";
import type { FC, ReactNode } from "react";

/** The frame of the screens before sign-in. */
export const AuthCard: FC<{ title: string; children: ReactNode }> = ({ title, children }) => (
  <main className="flex min-h-dvh flex-col items-center justify-center gap-6 p-4">
    <PageTitle page={title} />
    <Logo />
    <div className="card w-full max-w-sm p-6">
      <h1 className="mb-5 font-heading text-xl font-semibold">{title}</h1>
      {children}
    </div>
  </main>
);
