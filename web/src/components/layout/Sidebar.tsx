import { NavLink, useNavigate } from 'react-router-dom';
import { ChevronsLeft, ChevronsRight, Database } from 'lucide-react';
import { NAV_GROUPS } from '@/components/layout/nav';
import { useSettings } from '@/api/hooks';
import { ProgressBar } from '@/components/ui/Progress';
import { Dropdown, MenuDivider, MenuItem } from '@/components/ui/Dropdown';
import { useToast } from '@/lib/toast';
import { session } from '@/lib/session';
import { clampPercent } from '@/lib/num';

export function Sidebar({ collapsed, onToggle }: { collapsed: boolean; onToggle: () => void }) {
  const { data: settings } = useSettings();
  const { toast } = useToast();
  const navigate = useNavigate();
  const username = session.username() || 'analyst';
  const initials = username.slice(0, 2).toUpperCase();
  const usedPct = settings ? clampPercent((settings.retentionUsedGb / Math.max(1, settings.retentionTotalGb)) * 100) : 0;

  return (
    <aside
      className={`flex h-full shrink-0 flex-col bg-sidebar transition-[width] duration-200 ${
        collapsed ? 'w-[64px]' : 'w-[236px]'
      }`}
    >
      {/* Brand */}
      <div className="flex items-center gap-2.5 px-4 pb-2 pt-5">
        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-accent-600">
          <svg viewBox="0 0 24 24" className="h-4.5 w-4.5 h-[18px] w-[18px]" fill="none" stroke="white" strokeWidth="2">
            <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
            <circle cx="12" cy="12" r="2.5" fill="white" stroke="none" />
          </svg>
        </span>
        {!collapsed && (
          <span className="min-w-0">
            <span className="block truncate text-[15px] font-semibold leading-5 text-white">HoneyGrid</span>
            <span className="block truncate text-[11px] leading-4 text-white/40">Honeypot Network</span>
          </span>
        )}
        <button
          onClick={onToggle}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className={`ml-auto hidden rounded-md p-1 text-white/40 transition-colors hover:bg-white/10 hover:text-white lg:block ${
            collapsed ? 'absolute left-[52px] top-[26px] z-10' : ''
          }`}
        >
          {collapsed ? <ChevronsRight className="h-4 w-4" /> : <ChevronsLeft className="h-4 w-4" />}
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-3">
        {NAV_GROUPS.map((group) => (
          <div key={group.group}>
            {!collapsed && (
              <p className="mb-1.5 px-2.5 text-[10.5px] font-semibold uppercase tracking-[0.08em] text-white/30">
                {group.group}
              </p>
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  title={collapsed ? item.label : undefined}
                  className={({ isActive }) =>
                    `flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-colors ${
                      collapsed ? 'justify-center' : ''
                    } ${
                      isActive
                        ? 'bg-white/[0.08] text-white ring-1 ring-white/10'
                        : 'text-white/55 hover:bg-white/5 hover:text-white/90'
                    }`
                  }
                >
                  <item.icon className="h-[17px] w-[17px] shrink-0" strokeWidth={1.8} />
                  {!collapsed && <span className="truncate">{item.label}</span>}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      {/* Retention widget */}
      {!collapsed && settings && (
        <div className="mx-3 mb-3 rounded-xl bg-white/[0.05] p-3.5 ring-1 ring-white/[0.06]">
          <div className="flex items-center gap-2">
            <span className="flex h-6 w-6 items-center justify-center rounded-md bg-white/10">
              <Database className="h-3.5 w-3.5 text-white/70" />
            </span>
            <span className="text-[12px] font-medium text-white/80">Retention pool</span>
          </div>
          <ProgressBar value={usedPct} tone={usedPct > 85 ? 'danger' : 'accent'} className="mt-3 bg-white/10" />
          <p className="mt-2 text-[11px] leading-4 text-white/45">
            {settings.retentionUsedGb.toFixed(1)} GB of {settings.retentionTotalGb} GB · {settings.retentionDays}-day window
          </p>
          <NavLink to="/admin/settings" className="mt-2 inline-block text-[11.5px] font-medium text-accent-200 hover:text-white">
            Manage retention
          </NavLink>
        </div>
      )}

      {/* Profile */}
      <div className={`border-t border-white/[0.07] p-3 ${collapsed ? 'flex justify-center' : ''}`}>
        <Dropdown
          align="left"
          panelClassName="w-56"
          trigger={({ toggle }) => (
            <button
              onClick={toggle}
              className={`flex w-full items-center gap-2.5 rounded-lg px-1.5 py-1.5 text-left transition-colors hover:bg-white/5 ${
                collapsed ? 'justify-center' : ''
              }`}
            >
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-accent-500 text-xs font-semibold text-white">
                {initials}
              </span>
              {!collapsed && (
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[13px] font-medium text-white/90">{username}</span>
                  <span className="block truncate text-[11px] text-white/40">{session.role() || 'analyst'}</span>
                </span>
              )}
            </button>
          )}
        >
          {(close) => (
            <>
              <div className="px-3 py-2">
                <p className="text-[13px] font-medium text-ink">{username}</p>
                <p className="text-xs text-ink-muted">{session.role() || 'analyst'} · session authenticated</p>
              </div>
              <MenuDivider />
              <MenuItem
                onClick={() => {
                  close();
                  navigate('/admin/settings');
                }}
              >
                Account settings
              </MenuItem>
              <MenuItem onClick={close}>Signed-in sessions</MenuItem>
              <MenuDivider />
              <MenuItem
                danger
                onClick={() => {
                  close();
                  session.clear();
                  navigate('/login', { replace: true });
                }}
              >
                Sign out
              </MenuItem>
            </>
          )}
        </Dropdown>
      </div>
    </aside>
  );
}
