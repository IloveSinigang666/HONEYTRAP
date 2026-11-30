/** ⌘K global search palette — pages, sessions, indicators, techniques, sensors. */

import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity, CornerDownLeft, Crosshair, FileSearch, Globe, LayoutGrid, Loader2, Radar, Search,
  Server, SquareTerminal, Database, FolderSync, ShieldAlert, History, BarChart3, FileText, Puzzle, ScrollText, Settings, LayoutDashboard,
} from 'lucide-react';
import { useSearch } from '@/api/hooks';
import { SEVERITY_META } from '@/lib/constants';

interface Action {
  key: string;
  group: string;
  label: string;
  sublabel?: string;
  icon: React.ReactNode;
  run: () => void;
}

const NAV_ITEMS: { to: string; label: string; icon: React.ReactNode }[] = [
  { to: '/', label: 'Overview', icon: <LayoutDashboard className="h-4 w-4" /> },
  { to: '/honeypots', label: 'Honeypots', icon: <Radar className="h-4 w-4" /> },
  { to: '/live', label: 'Live Activity', icon: <Activity className="h-4 w-4" /> },
  { to: '/sessions', label: 'Sessions', icon: <History className="h-4 w-4" /> },
  { to: '/threat-intel', label: 'Threat Intelligence', icon: <ShieldAlert className="h-4 w-4" /> },
  { to: '/attack', label: 'MITRE ATT&CK', icon: <LayoutGrid className="h-4 w-4" /> },
  { to: '/indicators', label: 'Indicators', icon: <Crosshair className="h-4 w-4" /> },
  { to: '/analytics', label: 'Analytics', icon: <BarChart3 className="h-4 w-4" /> },
  { to: '/reports', label: 'Reports', icon: <FileText className="h-4 w-4" /> },
  { to: '/admin/integrations', label: 'Integrations', icon: <Puzzle className="h-4 w-4" /> },
  { to: '/admin/audit', label: 'Audit Logs', icon: <ScrollText className="h-4 w-4" /> },
  { to: '/admin/settings', label: 'Settings', icon: <Settings className="h-4 w-4" /> },
];

const PROTOCOL_ICONS: Record<string, React.ReactNode> = {
  ssh: <SquareTerminal className="h-4 w-4" />,
  http: <Globe className="h-4 w-4" />,
  ftp: <FolderSync className="h-4 w-4" />,
  mysql: <Database className="h-4 w-4" />,
};

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [debounced, setDebounced] = useState('');
  const [selected, setSelected] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(query), 160);
    return () => window.clearTimeout(t);
  }, [query]);

  const { data, isFetching } = useSearch(debounced);

  const actions = useMemo<Action[]>(() => {
    if (!open) return [];
    const q = query.trim().toLowerCase();
    const list: Action[] = [];

    for (const item of NAV_ITEMS) {
      if (!q || item.label.toLowerCase().includes(q)) {
        list.push({
          key: `nav:${item.to}`,
          group: 'Navigation',
          label: item.label,
          icon: item.icon,
          run: () => navigate(item.to),
        });
      }
    }
    if (data) {
      for (const s of data.sessions) {
        list.push({
          key: `ses:${s.id}`,
          group: 'Sessions',
          label: s.id,
          sublabel: `${s.sourceIp} · ${s.classification} · ${SEVERITY_META[s.severity].label}`,
          icon: PROTOCOL_ICONS[s.protocol],
          run: () => navigate(`/sessions?id=${s.id}`),
        });
      }
      for (const i of data.indicators) {
        list.push({
          key: `ioc:${i.id}`,
          group: 'Indicators',
          label: i.value,
          sublabel: i.type,
          icon: <Crosshair className="h-4 w-4" />,
          run: () => navigate(`/indicators?q=${encodeURIComponent(i.value)}`),
        });
      }
      for (const t of data.techniques) {
        list.push({
          key: `tec:${t.id}`,
          group: 'MITRE ATT&CK',
          label: `${t.id} — ${t.name}`,
          icon: <LayoutGrid className="h-4 w-4" />,
          run: () => navigate(`/attack?focus=${encodeURIComponent(t.id)}`),
        });
      }
      for (const s of data.sensors) {
        list.push({
          key: `sen:${s.id}`,
          group: 'Sensors',
          label: s.name,
          sublabel: `Sensor · ${s.status}`,
          icon: <Server className="h-4 w-4" />,
          run: () => navigate('/honeypots'),
        });
      }
    }
    return list;
  }, [open, query, data, navigate]);

  useEffect(() => {
    setSelected(0);
  }, [debounced, open]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setDebounced('');
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  if (!open) return null;

  const groups: { group: string; items: Action[] }[] = [];
  for (const action of actions) {
    const last = groups[groups.length - 1];
    if (last && last.group === action.group) last.items.push(action);
    else groups.push({ group: action.group, items: [action] });
  }

  const flat = groups.flatMap((g) => g.items);

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelected((s) => Math.min(flat.length - 1, s + 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelected((s) => Math.max(0, s - 1));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const action = flat[selected];
      if (action) {
        action.run();
        onClose();
      }
    }
  };

  let flatIndex = -1;

  return (
    <div className="fixed inset-0 z-[90]">
      <div className="absolute inset-0 bg-ink/25 backdrop-blur-[2px]" onClick={onClose} />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Global search"
        className="absolute left-1/2 top-[12vh] w-[min(620px,92vw)] -translate-x-1/2 animate-fade-in overflow-hidden rounded-2xl border border-line bg-white shadow-pop"
      >
        <div className="flex items-center gap-3 border-b border-line px-4">
          {isFetching ? <Loader2 className="h-4 w-4 animate-spin text-ink-faint" /> : <Search className="h-4 w-4 text-ink-faint" />}
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Search sessions, source IPs, indicators, techniques…"
            className="h-12 flex-1 bg-transparent text-sm text-ink placeholder:text-ink-faint focus:outline-none"
          />
          <span className="mono rounded border border-line bg-[#F7F8FA] px-1.5 py-0.5 text-[10.5px] text-ink-faint">ESC</span>
        </div>
        <div className="max-h-[52vh] overflow-y-auto p-2">
          {flat.length === 0 && (
            <div className="flex flex-col items-center py-10 text-center">
              <FileSearch className="mb-2 h-5 w-5 text-ink-faint" />
              <p className="text-sm font-medium text-ink">No matches for “{query}”</p>
              <p className="mt-1 text-[13px] text-ink-muted">Try a session ID, IP address or technique ID.</p>
            </div>
          )}
          {groups.map((group) => (
            <div key={group.group} className="mb-1">
              <p className="px-3 pb-1 pt-2 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">{group.group}</p>
              {group.items.map((action) => {
                flatIndex++;
                const isActive = flatIndex === selected;
                const myIndex = flatIndex;
                return (
                  <button
                    key={action.key}
                    onMouseEnter={() => setSelected(myIndex)}
                    onClick={() => {
                      action.run();
                      onClose();
                    }}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left ${
                      isActive ? 'bg-accent-soft' : ''
                    }`}
                  >
                    <span className={isActive ? 'text-accent-700' : 'text-ink-faint'}>{action.icon}</span>
                    <span className="min-w-0 flex-1">
                      <span className={`block truncate text-[13.5px] font-medium ${isActive ? 'text-accent-800' : 'text-ink'}`}>
                        {action.label}
                      </span>
                      {action.sublabel && <span className="block truncate text-xs text-ink-muted">{action.sublabel}</span>}
                    </span>
                    {isActive && <CornerDownLeft className="h-3.5 w-3.5 text-accent-600" />}
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
