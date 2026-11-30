import type { LucideIcon } from 'lucide-react';
import {
  Activity, BarChart3, Crosshair, FileText, History, LayoutDashboard, LayoutGrid,
  Puzzle, Radar, ScrollText, Settings, ShieldAlert,
} from 'lucide-react';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
}

export const NAV_GROUPS: { group: string; items: NavItem[] }[] = [
  {
    group: 'Workspace',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
      { to: '/honeypots', label: 'Honeypots', icon: Radar },
      { to: '/live', label: 'Live Activity', icon: Activity },
      { to: '/sessions', label: 'Sessions', icon: History },
      { to: '/threat-intel', label: 'Threat Intelligence', icon: ShieldAlert },
      { to: '/attack', label: 'MITRE ATT&CK', icon: LayoutGrid },
      { to: '/indicators', label: 'Indicators', icon: Crosshair },
      { to: '/analytics', label: 'Analytics', icon: BarChart3 },
      { to: '/reports', label: 'Reports', icon: FileText },
    ],
  },
  {
    group: 'Administration',
    items: [
      { to: '/admin/integrations', label: 'Integrations', icon: Puzzle },
      { to: '/admin/audit', label: 'Audit Logs', icon: ScrollText },
      { to: '/admin/settings', label: 'Settings', icon: Settings },
    ],
  },
];
