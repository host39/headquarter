import { isAdministrator, useUser } from "@web/auth/session";
import { PageHeader } from "@web/components/Layout/PageHeader";
import { AccountSection } from "@web/components/Settings/AccountSection";
import { AppearanceSection } from "@web/components/Settings/AppearanceSection";
import { EnrollmentSection } from "@web/components/Settings/EnrollmentSection";
import { HistorySection } from "@web/components/Settings/HistorySection";
import { PeopleSection } from "@web/components/Settings/PeopleSection";
import { UpdatesSection } from "@web/components/Settings/UpdatesSection";
import { UpkeepSection } from "@web/components/Settings/UpkeepSection";
import { useCurrentInView } from "@web/hooks/useCurrentInView";
import NotFoundPage from "@web/routes/not-found/page";
import path from "@web/routes/path";
import type { FC } from "react";
import { NavLink, useParams } from "react-router-dom";

type Section = { key: string; name: string; Content: FC; administrator?: boolean };

const SECTIONS: Section[] = [
  { key: "", name: "General", Content: AppearanceSection },
  { key: "users", name: "Users And Roles", Content: PeopleSection, administrator: true },
  {
    key: "enrollment",
    name: "Devices And Enrollment",
    Content: EnrollmentSection,
    administrator: true,
  },
  { key: "history", name: "History And Retention", Content: HistorySection, administrator: true },
  { key: "updates", name: "Agent Updates", Content: UpdatesSection, administrator: true },
  { key: "upkeep", name: "Upkeep", Content: UpkeepSection, administrator: true },
  { key: "account", name: "Account", Content: AccountSection },
];

const SettingsPage: FC = () => {
  const { section = "" } = useParams();
  const administrator = isAdministrator(useUser());
  const sections = SECTIONS.filter((entry) => administrator || !entry.administrator);
  const current = sections.find(({ key }) => key === section);
  const row = useCurrentInView(section);
  if (!current) return <NotFoundPage />;
  return (
    <>
      <PageHeader title="Settings" note={`Headquarter on ${window.location.hostname}`} />
      <div className="grid items-start gap-5 md:grid-cols-[13rem_minmax(0,1fr)]">
        <nav
          ref={row}
          aria-label="Settings"
          className="flex gap-2 overflow-x-auto max-md:-mx-4 max-md:px-4 md:flex-col md:gap-1"
        >
          {sections.map(({ key, name }) => (
            <NavLink
              key={key}
              to={key ? `${path.settings}/${key}` : path.settings}
              end
              replace
              className="flex h-10 shrink-0 items-center rounded-lg px-2.5 font-medium whitespace-nowrap hover:bg-neutral-tint aria-[current=page]:bg-accent-tint aria-[current=page]:text-accent-hover max-md:border max-md:border-line max-md:px-3 md:h-9.5"
            >
              {name}
            </NavLink>
          ))}
        </nav>
        <div className="grid min-w-0 gap-5">
          <current.Content />
        </div>
      </div>
    </>
  );
};

export default SettingsPage;
