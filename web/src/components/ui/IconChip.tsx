import type { LucideIcon } from 'lucide-react';

const CHIP_CLASSES = {
  accent: 'bg-accent-soft text-accent-600',
  success: 'bg-success-soft text-success',
  warning: 'bg-warning-soft text-warning',
  danger: 'bg-danger-soft text-danger',
  neutral: 'bg-neutral-soft text-ink-muted',
} as const;

export type ChipTone = keyof typeof CHIP_CLASSES;

export function IconChip({
  icon: Icon,
  tone = 'accent',
  size = 'md',
  className = '',
}: {
  icon: LucideIcon;
  tone?: ChipTone;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}) {
  const sizes = { sm: 'h-8 w-8 rounded-lg [&>svg]:h-4 [&>svg]:w-4', md: 'h-10 w-10 rounded-xl [&>svg]:h-5 [&>svg]:w-5', lg: 'h-12 w-12 rounded-xl [&>svg]:h-6 [&>svg]:w-6' };
  return (
    <span className={`inline-flex shrink-0 items-center justify-center ${sizes[size]} ${CHIP_CLASSES[tone]} ${className}`}>
      <Icon strokeWidth={1.8} />
    </span>
  );
}
