import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react';
import type { CheckStatus } from '../types/security';

const STATUS_META: Record<
  CheckStatus,
  { label: string; colorClass: string; bgClass: string; Icon: typeof CheckCircle2 }
> = {
  pass: {
    label: 'Pass',
    colorClass: 'text-[#15803D]',
    bgClass: 'bg-[#F0FDF4]',
    Icon: CheckCircle2,
  },
  warn: {
    label: 'Warning',
    colorClass: 'text-[#B45309]',
    bgClass: 'bg-[#FFFBEB]',
    Icon: AlertTriangle,
  },
  missing: {
    label: 'Missing',
    colorClass: 'text-[#B91C1C]',
    bgClass: 'bg-[#FEF2F2]',
    Icon: XCircle,
  },
  info: {
    label: 'Info',
    colorClass: 'text-[#334155]',
    bgClass: 'bg-[#F1F5F9]',
    Icon: Info,
  },
};

export function StatusLabel({ status }: { status: CheckStatus }) {
  const meta = STATUS_META[status];
  const Icon = meta.Icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${meta.colorClass}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
}

export function getGradeColor(grade: string): string {
  if (grade === 'A+' || grade === 'A') return '#15803D';
  if (grade === 'B') return '#0F4C81';
  if (grade === 'C') return '#B45309';
  return '#B91C1C';
}
