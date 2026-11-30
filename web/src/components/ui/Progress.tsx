import { clampPercent } from '@/lib/num';

export function ProgressBar({
  value,
  tone = 'accent',
  className = '',
}: {
  /** 0-100 */
  value: number;
  tone?: 'accent' | 'success' | 'warning' | 'danger';
  className?: string;
}) {
  const v = clampPercent(value);
  const colors = {
    accent: 'bg-accent-600',
    success: 'bg-success',
    warning: 'bg-warning',
    danger: 'bg-danger',
  };
  return (
    <div className={`h-1.5 w-full overflow-hidden rounded-full bg-[#E9EDF2] ${className}`}>
      <div className={`h-full rounded-full transition-all duration-500 ${colors[tone]}`} style={{ width: `${v}%` }} />
    </div>
  );
}

/** Horizontal meter used for confidence / reputation scores. */
export function Meter({ value, className = '' }: { value: number; className?: string }) {
  const v = clampPercent(value);
  const color = v >= 75 ? 'bg-danger' : v >= 50 ? 'bg-warning' : 'bg-accent-500';
  return (
    <div className={`flex items-center gap-2 ${className}`}>
      <div className="h-1.5 w-full max-w-[80px] overflow-hidden rounded-full bg-[#E9EDF2]">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${v}%` }} />
      </div>
      <span className="text-xs font-medium tabular-nums text-ink-muted">{Math.round(v)}%</span>
    </div>
  );
}
