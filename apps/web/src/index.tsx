import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ApiError } from "@web/api/client";
import { captureMailLink } from "@web/auth/mail-link";
import { subscribeToken } from "@web/auth/token";
import { ErrorBoundary } from "@web/components/Error/ErrorBoundary";
import { Notices } from "@web/components/Shell/Notices";
import { UpdateNotice } from "@web/components/UpdateNotice/UpdateNotice";
import { startPwa } from "@web/pwa/release";
import { AppRouter } from "@web/routes";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5000,
      // The server's own answers do not change by asking again.
      retry: (failures, error) => failures < 2 && !(error instanceof ApiError),
    },
  },
});
// What one person loaded is not for the next one.
subscribeToken(() => queryClient.clear());

const container = document.getElementById("root");
if (container) {
  captureMailLink();
  createRoot(container).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <ErrorBoundary>
            <AppRouter />
          </ErrorBoundary>
          <UpdateNotice />
        </BrowserRouter>
        <Notices />
      </QueryClientProvider>
    </StrictMode>
  );
}

startPwa();
