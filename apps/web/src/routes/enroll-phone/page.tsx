import { ButtonLink } from "@web/components/Button/Button";
import { AuthCard } from "@web/components/Shell/AuthCard";
import { useSecretLink } from "@web/hooks/useSecretLink";
import { PHONE_GUIDE } from "@web/lib/devices";
import { enrollLink } from "@web/lib/phone";
import type { FC } from "react";

/** Where the code of a new phone's token leads: from the phone's browser into the app. */
const EnrollPhonePage: FC = () => {
  const token = useSecretLink();
  return (
    <AuthCard title="Enroll This Phone">
      <div className="flex flex-col gap-4">
        <p>Install the Headquarter app on this phone, then open it with the token filled in.</p>
        <ButtonLink to={enrollLink(window.location.origin, token)} variant="primary">
          Open The App
        </ButtonLink>
        <a href={PHONE_GUIDE} className="text-link self-center">
          Install The App
        </a>
      </div>
    </AuthCard>
  );
};

export default EnrollPhonePage;
