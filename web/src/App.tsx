import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppFrame } from '@/components/layout/AppFrame';
import { RangeProvider } from '@/lib/range';
import { ToastProvider } from '@/lib/toast';
import { session } from '@/lib/session';
import LoginPage from '@/features/auth/LoginPage';
import OverviewPage from '@/features/overview/OverviewPage';
import HoneypotsPage from '@/features/honeypots/HoneypotsPage';
import LiveActivityPage from '@/features/live/LiveActivityPage';
import SessionsPage from '@/features/sessions/SessionsPage';
import ThreatIntelPage from '@/features/threat-intel/ThreatIntelPage';
import AttackPage from '@/features/attack/AttackPage';
import IndicatorsPage from '@/features/indicators/IndicatorsPage';
import AnalyticsPage from '@/features/analytics/AnalyticsPage';
import ReportsPage from '@/features/reports/ReportsPage';
import IntegrationsPage from '@/features/admin/IntegrationsPage';
import AuditLogsPage from '@/features/admin/AuditLogsPage';
import SettingsPage from '@/features/admin/SettingsPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function RequireAuth({ children }: { children: React.ReactElement }) {
  if (!session.valid()) return <LoginPage />;
  return children;
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <RangeProvider>
          <BrowserRouter>
            <Routes>
              <Route path="/login" element={session.valid() ? <Navigate to="/" replace /> : <LoginPage />} />
              <Route element={<RequireAuth><AppFrame /></RequireAuth>}>
                <Route path="/" element={<OverviewPage />} />
                <Route path="/honeypots" element={<HoneypotsPage />} />
                <Route path="/live" element={<LiveActivityPage />} />
                <Route path="/sessions" element={<SessionsPage />} />
                <Route path="/threat-intel" element={<ThreatIntelPage />} />
                <Route path="/attack" element={<AttackPage />} />
                <Route path="/indicators" element={<IndicatorsPage />} />
                <Route path="/analytics" element={<AnalyticsPage />} />
                <Route path="/reports" element={<ReportsPage />} />
                <Route path="/admin/integrations" element={<IntegrationsPage />} />
                <Route path="/admin/audit" element={<AuditLogsPage />} />
                <Route path="/admin/settings" element={<SettingsPage />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Route>
            </Routes>
          </BrowserRouter>
        </RangeProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}
