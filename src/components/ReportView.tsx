import { useMemo, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, Download, Search, ShieldCheck } from 'lucide-react';
import type { CheckStatus, ConfigPlatform, SecurityCheckItem, SecurityReport } from '../types/security';
import { StatusLabel } from './StatusIcon';
import { ScoreRing } from './ScoreRing';

interface ReportViewProps {
  report: SecurityReport;
  onGoToChecklist: () => void;
}

const PLATFORM_LABELS: Record<ConfigPlatform, string> = {
  nginx: 'Nginx',
  apache: 'Apache',
  express: 'Express',
  cloudflare: 'Cloudflare',
};

function CopyButton({ text, label }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be blocked in restricted contexts
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="inline-flex items-center gap-1.5 rounded-md border border-[#D0D5DD] bg-white px-2.5 py-1 text-xs font-medium text-[#344054] transition-colors hover:bg-[#F9FAFB] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0F4C81] whitespace-nowrap shrink-0 cursor-pointer"
      aria-label={label ?? 'Copy code snippet'}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-[#15803D]" /> : <Copy className="h-3.5 w-3.5" />}
      <span>{copied ? 'Copied' : 'Copy'}</span>
    </button>
  );
}

function CheckRow({
  item,
  expanded,
  onToggle,
}: {
  item: SecurityCheckItem;
  expanded: boolean;
  onToggle: () => void;
}) {
  const snippetPlatforms = Object.keys(item.snippets) as ConfigPlatform[];
  const [platform, setPlatform] = useState<ConfigPlatform>(snippetPlatforms[0] ?? 'nginx');
  const activeSnippet = item.snippets[platform] ?? item.snippets[snippetPlatforms[0]];

  return (
    <div className="border-b border-[#E4E7EC] last:border-b-0">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="flex w-full items-center gap-4 px-5 py-3.5 text-left transition-colors hover:bg-[#F9FAFB] focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-[#0F4C81] cursor-pointer"
      >
        <span className="text-[#667085] shrink-0" aria-hidden="true">
          {expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
            <span className="text-sm font-medium text-[#101828]">{item.title}</span>
            <span className="text-xs text-[#667085]">{item.category}</span>
          </div>
          <p className="mt-0.5 truncate font-mono text-xs text-[#475467]">{item.observed}</p>
        </div>
        <div className="flex items-center gap-6 shrink-0">
          <span className="hidden sm:inline font-mono text-xs text-[#667085] tabular-nums">
            {item.earned}/{item.weight} pts
          </span>
          <div className="w-[74px] flex justify-end">
            <StatusLabel status={item.status} />
          </div>
        </div>
      </button>

      {expanded && (
        <div className="bg-[#F9FAFB] px-5 py-4 pl-12 border-t border-[#EAECF0] space-y-3">
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <p className="text-xs font-medium text-[#475467]">Why it matters</p>
              <p className="mt-1 text-sm text-[#344054] leading-relaxed">{item.summary}</p>
            </div>
            <div>
              <p className="text-xs font-medium text-[#475467]">Recommended fix</p>
              <p className="mt-1 text-sm text-[#344054] leading-relaxed">{item.recommendation}</p>
            </div>
          </div>

          {item.observed && (
            <div>
              <p className="text-xs font-medium text-[#475467]">Observed value</p>
              <p className="mt-1 break-all font-mono text-xs text-[#101828] bg-white border border-[#E4E7EC] rounded-md px-3 py-2">
                {item.observed}
              </p>
            </div>
          )}

          {snippetPlatforms.length > 0 && activeSnippet && (
            <div className="pt-1">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-1 rounded-lg bg-[#EAECF0] p-0.5" role="tablist" aria-label={`Config snippet platform for ${item.title}`}>
                  {snippetPlatforms.map((plat) => (
                    <button
                      key={plat}
                      type="button"
                      role="tab"
                      aria-selected={platform === plat}
                      onClick={() => setPlatform(plat)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        platform === plat
                          ? 'bg-white text-[#101828] shadow-xs'
                          : 'text-[#475467] hover:text-[#101828]'
                      }`}
                    >
                      {PLATFORM_LABELS[plat]}
                    </button>
                  ))}
                </div>
                <CopyButton text={activeSnippet} label={`Copy ${PLATFORM_LABELS[platform]} fix for ${item.title}`} />
              </div>
              <pre className="overflow-x-auto rounded-md border border-[#E4E7EC] bg-white px-3.5 py-2.5 font-mono text-xs text-[#101828] leading-relaxed">
                <code>{activeSnippet}</code>
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function ReportView({ report, onGoToChecklist }: ReportViewProps) {
  const [statusFilter, setStatusFilter] = useState<'all' | CheckStatus>('all');
  const [query, setQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(() => {
    const firstRisk = report.checks.find((c) => c.status === 'missing' || c.status === 'warn');
    return firstRisk?.id ?? null;
  });
  const [showRawHeaders, setShowRawHeaders] = useState(false);

  const filteredChecks = useMemo(() => {
    const q = query.trim().toLowerCase();
    return report.checks.filter((c) => {
      if (statusFilter !== 'all' && c.status !== statusFilter) return false;
      if (!q) return true;
      return (
        c.title.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.observed.toLowerCase().includes(q) ||
        (c.headerKey?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [report.checks, statusFilter, query]);

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `siteguard-${report.hostname.replace(/[^a-z0-9.-]/gi, '_')}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const formattedDate = new Date(report.checkedAt).toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });

  const sourceLabel =
    report.source === 'live'
      ? 'Live passive check'
      : report.source === 'sample'
        ? 'Sample demo report'
        : 'Analyzed from pasted headers';

  const headerEntries = Object.entries(report.rawHeaders).sort(([a], [b]) => a.localeCompare(b));

  return (
    <div className="space-y-6">
      {/* Top summary card */}
      <section className="rounded-xl border border-[#E4E7EC] bg-white p-6">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:gap-5 min-w-0">
            <ScoreRing score={report.score} grade={report.grade} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-[#667085]">
                <span>{sourceLabel}</span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{formattedDate}</span>
                {report.statusCode ? (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">HTTP {report.statusCode}</span>
                  </>
                ) : null}
              </div>
              <h2 className="mt-1 break-all font-display text-xl font-semibold text-[#101828]">
                {report.hostname}
              </h2>
              <p className="mt-0.5 break-all font-mono text-xs text-[#475467]">{report.finalUrl}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleDownloadJson}
              className="inline-flex items-center gap-2 rounded-lg border border-[#D0D5DD] bg-white px-3.5 py-2 text-xs font-medium text-[#344054] transition-colors hover:bg-[#F9FAFB] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={onGoToChecklist}
              className="inline-flex items-center gap-2 rounded-lg bg-[#0F4C81] px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-[#0D3F6B] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Open Hardening Checklist</span>
            </button>
          </div>
        </div>

        <div className="mt-6 grid grid-cols-2 gap-4 border-t border-[#EAECF0] pt-5 sm:grid-cols-4">
          <div>
            <p className="text-xs text-[#667085]">Passed Checks</p>
            <p
              className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${
                report.counts.pass > 0 ? 'text-[#15803D]' : 'text-[#667085]'
              }`}
            >
              {report.counts.pass}
            </p>
          </div>
          <div>
            <p className="text-xs text-[#667085]">Warnings</p>
            <p
              className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${
                report.counts.warn > 0 ? 'text-[#B45309]' : 'text-[#667085]'
              }`}
            >
              {report.counts.warn}
            </p>
          </div>
          <div>
            <p className="text-xs text-[#667085]">Missing Controls</p>
            <p
              className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${
                report.counts.missing > 0 ? 'text-[#B91C1C]' : 'text-[#667085]'
              }`}
            >
              {report.counts.missing}
            </p>
          </div>
          <div>
            <p className="text-xs text-[#667085]">TLS Protocol</p>
            <p className="mt-1 font-mono text-lg font-semibold text-[#101828] tabular-nums">
              {report.tls?.available ? report.tls.protocol ?? 'Unknown' : 'Not inspected'}
            </p>
          </div>
        </div>

        <p className="mt-4 text-xs text-[#667085] leading-relaxed">
          Scope note: Passive checks inspect public HTTP response headers, cookie flags, TLS certificates, and DNS records. They cannot verify backend source code, database queries, authentication logic, or server firewall rules.
        </p>
      </section>

      {/* Filter bar + Checks table */}
      <section className="rounded-xl border border-[#E4E7EC] bg-white overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-[#E4E7EC] px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-1 rounded-lg bg-[#F2F4F7] p-1 overflow-x-auto" role="tablist" aria-label="Filter security checks by status">
            {(
              [
                ['all', `All (${report.checks.length})`],
                ['missing', `Missing (${report.counts.missing})`],
                ['warn', `Warnings (${report.counts.warn})`],
                ['pass', `Passed (${report.counts.pass})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={statusFilter === key}
                onClick={() => setStatusFilter(key)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  statusFilter === key
                    ? 'bg-white text-[#101828] shadow-xs'
                    : 'text-[#475467] hover:text-[#101828]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#667085]" aria-hidden="true" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter checks or headers…"
              aria-label="Filter checks or headers"
              className="w-full rounded-lg border border-[#D0D5DD] bg-white py-1.5 pl-8 pr-3 text-xs text-[#101828] placeholder:text-[#667085] focus:border-[#0F4C81] focus:outline-none focus:ring-2 focus:ring-[#0F4C81]/15"
            />
          </div>
        </div>

        <div data-testid="checks-list">
          {filteredChecks.length === 0 ? (
            <div className="px-5 py-10 text-center">
              <p className="text-sm font-medium text-[#344054]">No checks match your current filter.</p>
              <button
                type="button"
                onClick={() => {
                  setStatusFilter('all');
                  setQuery('');
                }}
                className="mt-2 text-xs font-medium text-[#0F4C81] hover:underline cursor-pointer"
              >
                Reset filters
              </button>
            </div>
          ) : (
            filteredChecks.map((item) => (
              <CheckRow
                key={item.id}
                item={item}
                expanded={expandedId === item.id}
                onToggle={() => setExpandedId(expandedId === item.id ? null : item.id)}
              />
            ))
          )}
        </div>
      </section>

      {/* Collapsible raw headers */}
      {headerEntries.length > 0 && (
        <section className="rounded-xl border border-[#E4E7EC] bg-white overflow-hidden">
          <button
            type="button"
            onClick={() => setShowRawHeaders((v) => !v)}
            aria-expanded={showRawHeaders}
            className="flex w-full items-center justify-between px-5 py-3.5 text-left hover:bg-[#F9FAFB] cursor-pointer"
          >
            <div className="flex items-center gap-2">
              {showRawHeaders ? (
                <ChevronDown className="h-4 w-4 text-[#667085]" />
              ) : (
                <ChevronRight className="h-4 w-4 text-[#667085]" />
              )}
              <span className="text-sm font-medium text-[#101828]">
                Observed Response Headers ({headerEntries.length})
              </span>
            </div>
            <span className="text-xs text-[#667085]">{showRawHeaders ? 'Hide' : 'Show'}</span>
          </button>

          {showRawHeaders && (
            <div className="border-t border-[#E4E7EC] overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <tbody>
                  {headerEntries.map(([k, v]) => (
                    <tr key={k} className="border-b border-[#EAECF0] last:border-b-0">
                      <th className="w-60 px-5 py-2.5 align-top font-mono text-xs font-medium text-[#344054] bg-[#F9FAFB]">
                        {k}
                      </th>
                      <td className="px-5 py-2.5 align-top font-mono text-xs text-[#101828] break-all">
                        {v}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
