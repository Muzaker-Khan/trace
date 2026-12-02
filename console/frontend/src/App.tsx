import { lazy } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { OverlayProvider } from "./components/overlays";
import { RequirePermission, Shell } from "./components/Shell";
import { AuthProvider } from "./lib/auth";
import { ChangePasswordPage, LoginPage } from "./pages/AuthPages";

// Each page is its own chunk, fetched the first time it is opened, so signing
// in doesn't download the engine charts or the administration console.
const OverviewPage = lazy(() => import("./pages/OverviewPage"));
const IncidentsPage = lazy(() => import("./pages/IncidentsPage"));
const IncidentPage = lazy(() => import("./pages/IncidentPage"));
const AlertsPage = lazy(() => import("./pages/AlertsPage"));
const FindingsPage = lazy(() => import("./pages/FindingsPage"));
const InvestigatePage = lazy(() => import("./pages/InvestigatePage"));
const PentestPage = lazy(() => import("./pages/PentestPage"));
const ResponsePage = lazy(() => import("./pages/ResponsePage"));
const EnginePage = lazy(() => import("./pages/EnginePage"));
const SettingsPage = lazy(() => import("./pages/SettingsPage"));
const AdminPage = lazy(() => import("./pages/AdminPage"));

const view = (page: React.ReactNode) => (
  <RequirePermission module="trace" action="view">
    {page}
  </RequirePermission>
);

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <OverlayProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/password" element={<ChangePasswordPage />} />

            <Route element={<Shell />}>
              <Route path="/" element={<Navigate to="/overview" replace />} />
              <Route path="/overview" element={view(<OverviewPage />)} />
              <Route path="/incidents" element={view(<IncidentsPage />)} />
              <Route path="/incidents/:id" element={view(<IncidentPage />)} />
              <Route path="/alerts" element={view(<AlertsPage />)} />
              <Route path="/findings" element={view(<FindingsPage />)} />
              <Route path="/investigate" element={view(<InvestigatePage />)} />
              <Route path="/pentest" element={view(<PentestPage />)} />
              <Route path="/response" element={view(<ResponsePage />)} />
              <Route path="/engine" element={view(<EnginePage />)} />
              <Route path="/settings" element={view(<SettingsPage />)} />
              <Route
                path="/admin"
                element={
                  <RequirePermission module="admin" action="admin">
                    <AdminPage />
                  </RequirePermission>
                }
              />
              <Route path="*" element={<Navigate to="/overview" replace />} />
            </Route>
          </Routes>
        </OverlayProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
