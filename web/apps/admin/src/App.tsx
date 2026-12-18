import React from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import type { YueGuardApiClient } from '@yueguard/api-client';
import { AdminAuthProvider } from './context/AdminAuthContext.tsx';
import {
  AdminRealtimeProvider,
  type RealtimeStreamLike,
} from './context/AdminRealtimeContext.tsx';
import { AdminAuthGuard } from './components/AdminAuthGuard.tsx';
import { AdminShell } from './layout/AdminShell.tsx';
import { LoginPage } from './pages/LoginPage.tsx';
import { DashboardPage } from './pages/DashboardPage.tsx';
import { FleetPage } from './pages/FleetPage.tsx';
import { AuditPage } from './pages/AuditPage.tsx';
import { ModulesPage } from './pages/ModulesPage.tsx';
import { HealthPage } from './pages/HealthPage.tsx';

export interface AdminAppProps {
  client?: YueGuardApiClient;
  createRealtimeClient?: () => RealtimeStreamLike;
}

export function AdminApp({
  client,
  createRealtimeClient,
}: AdminAppProps = {}): React.JSX.Element {
  return (
    <AdminAuthProvider client={client}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          element={
            <AdminAuthGuard>
              <AdminRealtimeProvider createRealtimeClient={createRealtimeClient}>
                <AdminShell />
              </AdminRealtimeProvider>
            </AdminAuthGuard>
          }
        >
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/fleet" element={<FleetPage />} />
          <Route path="/audit" element={<AuditPage />} />
          <Route path="/modules" element={<ModulesPage />} />
          <Route path="/health" element={<HealthPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes>
    </AdminAuthProvider>
  );
}

export default AdminApp;
