import { useMemo, useState } from 'react';
import { Check, RotateCcw } from 'lucide-react';
import { HARDENING_CHECKLIST } from '../utils/hardeningData';

interface ChecklistViewProps {
  checkedIds: string[];
  onToggle: (id: string) => void;
  onReset: () => void;
}

export function ChecklistView({ checkedIds, onToggle, onReset }: ChecklistViewProps) {
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const checkedSet = useMemo(() => new Set(checkedIds), [checkedIds]);

  const categories = useMemo(
    () => ['All', ...Array.from(new Set(HARDENING_CHECKLIST.map((item) => item.category)))],
    [],
  );

  const visibleItems = useMemo(() => {
    if (categoryFilter === 'All') return HARDENING_CHECKLIST;
    return HARDENING_CHECKLIST.filter((i) => i.category === categoryFilter);
  }, [categoryFilter]);

  const completedCount = checkedIds.filter((id) =>
    HARDENING_CHECKLIST.some((item) => item.id === id),
  ).length;
  const percent = Math.round((completedCount / HARDENING_CHECKLIST.length) * 100);

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-[#E4E7EC] bg-white p-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h1 className="font-display text-2xl font-semibold text-[#101828]">
              Hardening Checklist
            </h1>
            <p className="mt-1 text-sm text-[#475467] max-w-2xl">
              External header scans cannot verify your server code, database rules, or login setup. Work through these items with your developer or hosting panel to strengthen your site.
            </p>
          </div>
          <div className="flex items-center gap-4 shrink-0">
            <div className="text-right">
              <p className="font-mono text-2xl font-semibold text-[#101828] tabular-nums">
                {completedCount}/{HARDENING_CHECKLIST.length}
              </p>
              <p className="text-xs text-[#667085] tabular-nums">{percent}% verified</p>
            </div>
            <button
              type="button"
              onClick={onReset}
              disabled={completedCount === 0}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#D0D5DD] bg-white px-3 py-2 text-xs font-medium text-[#344054] transition-colors hover:bg-[#F9FAFB] disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset</span>
            </button>
          </div>
        </div>

        <div className="mt-5 h-2 w-full overflow-hidden rounded-full bg-[#EAECF0]" aria-hidden="true">
          <div
            className="h-full rounded-full bg-[#0F4C81] transition-[width] duration-150"
            style={{ width: `${percent}%` }}
          />
        </div>
      </section>

      <section className="rounded-xl border border-[#E4E7EC] bg-white overflow-hidden">
        <div className="border-b border-[#E4E7EC] px-5 py-3.5 overflow-x-auto">
          <div className="flex items-center gap-1 rounded-lg bg-[#F2F4F7] p-1 w-fit" role="tablist" aria-label="Filter checklist by category">
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                role="tab"
                aria-selected={categoryFilter === cat}
                onClick={() => setCategoryFilter(cat)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  categoryFilter === cat
                    ? 'bg-white text-[#101828] shadow-xs'
                    : 'text-[#475467] hover:text-[#101828]'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>

        <div className="divide-y divide-[#E4E7EC]" data-testid="checklist-items">
          {visibleItems.map((item) => {
            const done = checkedSet.has(item.id);
            return (
              <label
                key={item.id}
                className="flex items-start gap-4 px-5 py-4 transition-colors duration-100 hover:bg-[#F9FAFB] cursor-pointer"
              >
                <span className="relative mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center">
                  <input
                    type="checkbox"
                    checked={done}
                    onChange={() => onToggle(item.id)}
                    className="peer sr-only"
                  />
                  <span
                    className={`flex h-5 w-5 items-center justify-center rounded border transition-colors duration-100 ${
                      done
                        ? 'border-[#0F4C81] bg-[#0F4C81] text-white'
                        : 'border-[#D0D5DD] bg-white'
                    }`}
                  >
                    {done && <Check className="h-3.5 w-3.5 stroke-[2.5]" aria-hidden="true" />}
                  </span>
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                    <span
                      className={`text-sm font-medium ${
                        done ? 'text-[#667085] line-through' : 'text-[#101828]'
                      }`}
                    >
                      {item.title}
                    </span>
                    <span className="text-xs text-[#667085]">
                      {item.category} · {item.priority}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-[#475467] leading-relaxed">{item.description}</p>
                </div>
              </label>
            );
          })}
        </div>
      </section>
    </div>
  );
}
