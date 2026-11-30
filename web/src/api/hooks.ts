/** TanStack Query hooks — one place per resource. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type {
  AnalyticsPayload, AttackMatrixPayload, AttackTechnique, AttackTactic, AuditLog, Indicator,
  Integration, ListQuery, NotificationItem, OverviewPayload, Paged, RangeKey, Report,
  SearchResults, Sensor, Session, SessionDetail, Settings, SourceIntel,
} from '@honeypot/shared';
import { apiGet, apiPatch, apiPost, qs } from '@/lib/api';

export interface SessionQuery extends ListQuery {
  range?: RangeKey;
  protocol?: string;
  severity?: string;
  status?: string;
  investigation?: string;
}

export interface IndicatorQuery extends ListQuery {
  type?: string;
  status?: string;
  minConfidence?: number;
}

export function useOverview(range: RangeKey) {
  return useQuery({
    queryKey: ['overview', range],
    queryFn: () => apiGet<OverviewPayload>(`/api/overview?range=${range}`),
  });
}

export function useSessions(query: SessionQuery) {
  return useQuery({
    queryKey: ['sessions', query],
    queryFn: () => apiGet<Paged<Session>>(`/api/sessions${qs(query)}`),
  });
}

export function useSessionDetail(id: string | null) {
  return useQuery({
    queryKey: ['session', id],
    queryFn: () => apiGet<SessionDetail>(`/api/sessions/${id}`),
    enabled: Boolean(id),
  });
}

export function useSessionStatusMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, investigationStatus }: { id: string; investigationStatus: string }) =>
      apiPatch<Session>(`/api/sessions/${id}`, { investigationStatus }),
    onSuccess: (session) => {
      client.invalidateQueries({ queryKey: ['sessions'] });
      client.invalidateQueries({ queryKey: ['session', session.id] });
      client.invalidateQueries({ queryKey: ['overview'] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useAddNoteMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: string }) =>
      apiPost<Session>(`/api/sessions/${id}/notes`, { body }),
    onSuccess: (session) => {
      client.invalidateQueries({ queryKey: ['session', session.id] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useSensors() {
  return useQuery({
    queryKey: ['sensors'],
    queryFn: () => apiGet<Sensor[]>('/api/sensors'),
  });
}

export function useSensorMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) =>
      apiPatch<Sensor>(`/api/sensors/${id}`, body),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ['sensors'] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useSources(query: ListQuery) {
  return useQuery({
    queryKey: ['sources', query],
    queryFn: () => apiGet<Paged<SourceIntel>>(`/api/sources${qs(query)}`),
  });
}

export function useIndicators(query: IndicatorQuery) {
  return useQuery({
    queryKey: ['indicators', query],
    queryFn: () => apiGet<Paged<Indicator>>(`/api/indicators${qs(query)}`),
  });
}

export function useCreateIndicatorMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (body: Record<string, unknown>) => apiPost<{ ok: boolean }>('/api/indicators', body),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ['indicators'] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useIndicatorStatusMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiPatch<Indicator>(`/api/indicators/${id}`, { status }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ['indicators'] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useAttackMatrix(range: RangeKey) {
  return useQuery({
    queryKey: ['attack-matrix', range],
    queryFn: () => apiGet<AttackMatrixPayload>(`/api/attack/matrix?range=${range}`),
  });
}

export function useAttackCatalog() {
  return useQuery({
    queryKey: ['attack-catalog'],
    queryFn: () =>
      apiGet<{ tactics: AttackTactic[]; techniques: AttackTechnique[] }>('/api/attack/catalog'),
    staleTime: Infinity,
  });
}

export function useTechniqueSessions(techniqueId: string | null, range: RangeKey) {
  return useQuery({
    queryKey: ['technique-sessions', techniqueId, range],
    queryFn: () =>
      apiGet<{ technique: AttackTechnique; sessions: Session[] }>(
        `/api/attack/techniques/${techniqueId}/sessions?range=${range}&limit=8`,
      ),
    enabled: Boolean(techniqueId),
  });
}

export function useAnalytics(range: RangeKey) {
  return useQuery({
    queryKey: ['analytics', range],
    queryFn: () => apiGet<AnalyticsPayload>(`/api/analytics?range=${range}`),
  });
}

export function useReports(type?: string) {
  return useQuery({
    queryKey: ['reports', type ?? 'all'],
    queryFn: () => apiGet<Report[]>(`/api/reports${qs({ type })}`),
  });
}

export function useGenerateReportMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (body: { type: 'daily' | 'weekly'; date?: string }) =>
      apiPost<Report>('/api/reports/generate', body),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ['reports'] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useAuditLogs(query: ListQuery) {
  return useQuery({
    queryKey: ['audit', query],
    queryFn: () => apiGet<Paged<AuditLog>>(`/api/audit-logs${qs(query)}`),
  });
}

export function useSettings() {
  return useQuery({
    queryKey: ['settings'],
    queryFn: () => apiGet<Settings>('/api/settings'),
  });
}

export function useSettingsMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (body: Record<string, unknown>) => apiPatch<Settings>('/api/settings', body),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ['settings'] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useIntegrations() {
  return useQuery({
    queryKey: ['integrations'],
    queryFn: () => apiGet<Integration[]>('/api/integrations'),
  });
}

export function useIntegrationMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ key, status }: { key: string; status: string }) =>
      apiPatch<Integration>(`/api/integrations/${key}`, { status }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ['integrations'] });
      client.invalidateQueries({ queryKey: ['audit'] });
    },
  });
}

export function useSearch(query: string) {
  return useQuery({
    queryKey: ['search', query],
    queryFn: () => apiGet<SearchResults>(`/api/search?q=${encodeURIComponent(query)}`),
    enabled: query.trim().length >= 2,
    staleTime: 5_000,
  });
}

export function useNotifications() {
  return useQuery({
    queryKey: ['notifications'],
    queryFn: () => apiGet<NotificationItem[]>('/api/notifications'),
  });
}
