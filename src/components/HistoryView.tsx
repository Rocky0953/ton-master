import { ArrowUpRight, Trash2 } from 'lucide-react';
import type { SecurityReport } from '../types/security';
import { getGradeColor } from './StatusIcon';

interface HistoryViewProps {
  reports: SecurityReport[];
  onSelect: (report: SecurityReport) => void;
  onDelete: (id: string) => void;
  onClearAll: () => void;
  onStartCheck: () => void;
}

export function HistoryView({
  reports,
  onSelect,
  onDelete,
  onClearAll,
  onStartCheck,
}: HistoryViewProps) {
  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-[#E4E7EC] bg-white p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="font-display text-2xl font-semibold text-[#101828]">Scan History</h1>
            <p className="mt-1 text-sm text-[#475467]">
              Previous passive checks stored locally in this browser.
            </p>
          </div>
          {reports.length > 0 && (
            <button
              type="button"
              onClick={onClearAll}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#D0D5DD] bg-white px-3 py-2 text-xs font-medium text-[#B91C1C] transition-colors hover:bg-[#FEF2F2] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Clear History</span>
            </button>
          )}
        </div>
      </section>

      <section className="rounded-xl border border-[#E4E7EC] bg-white overflow-hidden">
        {reports.length === 0 ? (
          <div className="px-6 py-14 text-center">
            <p className="text-sm font-medium text-[#344054]">No reports saved yet</p>
            <p className="mt-1 text-xs text-[#667085]">
              Run a passive check or analyze pasted HTTP headers to build a history.
            </p>
            <button
              type="button"
              onClick={onStartCheck}
              className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-[#0F4C81] px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-[#0D3F6B] cursor-pointer"
            >
              Run First Check
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse" data-testid="history-table">
              <thead>
                <tr className="border-b border-[#E4E7EC] bg-[#F9FAFB] text-xs font-medium text-[#667085]">
                  <th className="px-5 py-3">Domain</th>
                  <th className="px-5 py-3">Source</th>
                  <th className="px-5 py-3 text-right">Grade</th>
                  <th className="px-5 py-3 text-right">Score</th>
                  <th className="px-5 py-3 text-right">Missing</th>
                  <th className="px-5 py-3">Checked</th>
                  <th className="px-5 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E4E7EC]">
                {reports.map((r) => (
                  <tr key={r.id} className="hover:bg-[#F9FAFB] transition-colors">
                    <td className="px-5 py-3.5 font-mono text-xs font-medium text-[#101828]">
                      {r.hostname}
                    </td>
                    <td className="px-5 py-3.5 text-xs text-[#475467]">
                      {r.source === 'live'
                        ? 'Live check'
                        : r.source === 'sample'
                          ? 'Sample demo'
                          : 'Pasted headers'}
                    </td>
                    <td
                      className="px-5 py-3.5 text-right font-display text-sm font-bold"
                      style={{ color: getGradeColor(r.grade) }}
                    >
                      {r.grade}
                    </td>
                    <td className="px-5 py-3.5 text-right font-mono text-xs text-[#344054] tabular-nums">
                      {r.score}/100
                    </td>
                    <td className="px-5 py-3.5 text-right font-mono text-xs text-[#B91C1C] tabular-nums">
                      {r.counts.missing}
                    </td>
                    <td className="px-5 py-3.5 text-xs text-[#667085] tabular-nums whitespace-nowrap">
                      {new Date(r.checkedAt).toLocaleString(undefined, {
                        dateStyle: 'short',
                        timeStyle: 'short',
                      })}
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onSelect(r)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[#0F4C81] hover:underline whitespace-nowrap cursor-pointer"
                        >
                          <span>Open</span>
                          <ArrowUpRight className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDelete(r.id)}
                          aria-label={`Delete report for ${r.hostname}`}
                          className="rounded p-1 text-[#667085] hover:bg-[#FEF2F2] hover:text-[#B91C1C] cursor-pointer"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
