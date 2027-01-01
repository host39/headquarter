import { captureMailLink } from "@web/auth/mail-link";
import { SessionScope } from "@web/auth/session";
import { ErrorBoundary } from "@web/components/Error/ErrorBoundary";
import { Notices } from "@web/components/Shell/Notices";
import { UpdateNotice } from "@web/components/UpdateNotice/UpdateNotice";
import { startPwa } from "@web/pwa/release";
import { AppRouter } from "@web/routes";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

const container = document.getElementById("root");
if (container) {
  captureMailLink();
  createRoot(container).render(
    <StrictMode>
      <BrowserRouter>
        <ErrorBoundary>
          <SessionScope>
            <AppRouter />
          </SessionScope>
        </ErrorBoundary>
        <UpdateNotice />
      </BrowserRouter>
      <Notices />
    </StrictMode>
  );
}

startPwa();
