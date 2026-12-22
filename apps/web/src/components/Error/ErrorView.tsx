import genericErrorIllustration from "@web/assets/images/generic-error.svg";
import { Button } from "@web/components/Button/Button";
import { CenteredPage } from "@web/components/Layout/CenteredPage";
import type { FC } from "react";

export const ErrorView: FC<{ onRetry: () => void }> = ({ onRetry }) => (
  <CenteredPage>
    <img src={genericErrorIllustration} alt="" className="mx-auto mb-6 h-56 w-auto" />
    <h1 className="page-heading">Something Went Wrong</h1>
    <div className="mt-6 flex justify-center gap-2">
      <Button onClick={() => window.location.assign("/")}>Go Home</Button>
      <Button variant="primary" onClick={onRetry}>
        Try Again
      </Button>
    </div>
  </CenteredPage>
);
