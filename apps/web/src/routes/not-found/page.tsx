import notFoundIllustration from "@web/assets/images/page-not-found.svg";
import { ButtonLink } from "@web/components/Button/Button";
import { CenteredPage } from "@web/components/Layout/CenteredPage";
import { PageTitle } from "@web/components/Layout/PageTitle";
import path from "@web/routes/path";
import type { FC } from "react";

const NotFoundPage: FC = () => (
  <CenteredPage>
    <PageTitle page="Page Not Found" />
    <img src={notFoundIllustration} alt="" className="mx-auto mb-6 h-64 w-auto" />
    <h1 className="page-heading">Page Not Found</h1>
    <div className="mt-6 flex justify-center">
      <ButtonLink to={path.home} variant="primary">
        Go Home
      </ButtonLink>
    </div>
  </CenteredPage>
);

export default NotFoundPage;
