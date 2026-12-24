import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  CheckSquare,
  Code2,
  History,
  Menu,
  Search,
  Shield,
  X,
} from 'lucide-react';
import type { SecurityReport } from './types/security';
import {
  evaluateSecurityReport,
  normalizeTargetUrl,
  parseRawHeaders,
} from './utils/securityChecks';
import { SAMPLE_PASTE_HEADERS, SAMPLE_STRONG_HEADERS } from './utils/hardeningData';
import { ReportView } from './components/ReportView';
import { ChecklistView } from './components/ChecklistView';
import { FixesView } from './components/FixesView';
import { HistoryView } from './components/HistoryView';

type ViewKey = 'analyzer' | 'checklist' | 'fixes' | 'history';
type InputMode = 'url' | 'headers';

const HISTORY_STORAGE_KEY = 'siteguard_history_v1';
const CHECKLIST_STORAGE_KEY = 'siteguard_checklist_v1';

const NAV_ITEMS: Array<{ key: ViewKey; label: string; Icon: typeof Shield }> = [
  { key: 'analyzer', label: 'Header Checker', Icon: Search },
  { key: 'checklist', label: 'Hardening Checklist', Icon: CheckSquare },
  { key: 'fixes', label: 'Config Templates', Icon: Code2 },
  { key: 'history', label: 'Scan History', Icon: History },
];

function loadStoredJson<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export default function App() {
  const [view, setView] = useState<ViewKey>('analyzer');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [inputMode, setInputMode] = useState<InputMode>('url');
  const [urlInput, setUrlInput] = useState('https://tonmaster.online');
  const [rawHeadersInput, setRawHeadersInput] = useState('');
  const [pasteDomainInput, setPasteDomainInput] = useState('https://tonmaster.online');

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [errorHint, setErrorHint] = useState<string | null>(null);

  const [history, setHistory] = useState<SecurityReport[]>(() =>
    loadStoredJson<SecurityReport[]>(HISTORY_STORAGE_KEY, []),
  );
  const [activeReport, setActiveReport] = useState<SecurityReport | null>(null);

  const [checkedIds, setCheckedIds] = useState<string[]>(() =>
    loadStoredJson<string[]>(CHECKLIST_STORAGE_KEY, []),
  );

  useEffect(() => {
    try {
      window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history.slice(0, 20)));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  useEffect(() => {
    try {
      window.localStorage.setItem(CHECKLIST_STORAGE_KEY, JSON.stringify(checkedIds));
    } catch {
      // Ignore storage quota errors
    }
  }, [checkedIds]);

  const saveReport = (report: SecurityReport) => {
    setActiveReport(report);
    setHistory((prev) => [report, ...prev].slice(0, 20));
  };

  const handleLiveCheck = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setErrorHint(null);

    const normalized = normalizeTargetUrl(urlInput);
    if (!normalized.ok) {
      setErrorMsg(normalized.error);
      return;
    }

    setLoading(true);
    try {
      const response = await fetch('/api/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: normalized.normalized }),
      });

      const payload = await response.json();
      if (!response.ok) {
        setErrorMsg(payload.error || 'Could not reach this website right now.');
        setErrorHint(
          payload.hint ||
            'You can copy the response headers from your terminal (curl -sI) and switch to Paste Headers to analyze them offline.',
        );
        return;
      }

      saveReport(payload as SecurityReport);
    } catch {
      setErrorMsg('Network error while contacting the passive checker service.');
      setErrorHint('Switch to Paste Headers to inspect copied curl or browser headers offline.');
    } finally {
      setLoading(false);
    }
  };

  const handlePasteAnalyze = (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setErrorHint(null);

    if (!rawHeadersInput.trim()) {
      setErrorMsg('Please paste HTTP response headers before analyzing.');
      return;
    }

    const parsed = parseRawHeaders(rawHeadersInput);
    if (Object.keys(parsed.headers).length === 0 && parsed.setCookies.length === 0) {
      setErrorMsg('No valid "Header-Name: value" lines were detected.');
      setErrorHint('Example: Strict-Transport-Security: max-age=31536000; includeSubDomains');
      return;
    }

    const norm = normalizeTargetUrl(pasteDomainInput || 'https://example.com');
    const targetUrl = norm.ok ? norm.normalized : 'https://example.com/';

    const report = evaluateSecurityReport({
      targetUrl,
      finalUrl: targetUrl,
      source: 'pasted',
      statusCode: parsed.statusCode,
      headers: parsed.headers,
      setCookies: parsed.setCookies,
    });

    saveReport(report);
  };

  const handleLoadSample = (kind: 'weak' | 'strong') => {
    setErrorMsg(null);
    setErrorHint(null);
    const sampleText = kind === 'strong' ? SAMPLE_STRONG_HEADERS : SAMPLE_PASTE_HEADERS;
    const parsed = parseRawHeaders(sampleText);
    const report = evaluateSecurityReport({
      targetUrl: kind === 'strong' ? 'https://hardened-example.org' : 'https://basic-example.org',
      finalUrl: kind === 'strong' ? 'https://hardened-example.org/' : 'https://basic-example.org/',
      source: 'sample',
      statusCode: parsed.statusCode,
      headers: parsed.headers,
      setCookies: parsed.setCookies,
      redirectsHttpToHttps: kind === 'strong',
      tls: {
        available: true,
        authorized: true,
        protocol: kind === 'strong' ? 'TLSv1.3' : 'TLSv1.2',
        issuer: "Let's Encrypt",
        daysRemaining: kind === 'strong' ? 78 : 19,
      },
      dns: {
        checked: true,
        spfRecord: kind === 'strong' ? 'v=spf1 -all' : undefined,
        dmarcRecord: kind === 'strong' ? 'v=DMARC1; p=reject' : undefined,
      },
    });
    saveReport(report);
  };

  const handleToggleChecklist = (id: string) => {
    setCheckedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleNavSelect = (next: ViewKey) => {
    setView(next);
    setMobileMenuOpen(false);
  };

  const activeNavTitle = NAV_ITEMS.find((n) => n.key === view)?.label ?? 'Header Checker';

  return (
    <div className="min-h-screen bg-[#F7F8FA] text-[#101828] flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:flex lg:w-60 lg:flex-col lg:fixed lg:inset-y-0 border-r border-[#E4E7EC] bg-white">
        <div className="flex h-16 items-center gap-2.5 border-b border-[#E4E7EC] px-5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#0F4C81] text-white shrink-0">
            <Shield className="h-4 w-4" aria-hidden="true" />
          </div>
          <span className="font-display text-base font-bold tracking-tight text-[#101828] whitespace-nowrap">
            SiteGuard
          </span>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Main navigation">
          {NAV_ITEMS.map(({ key, label, Icon }) => {
            const active = view === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => handleNavSelect(key)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-[#EEF4FA] text-[#0F4C81]'
                    : 'text-[#475467] hover:bg-[#F9FAFB] hover:text-[#101828]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#E4E7EC] px-5 py-4 text-xs text-[#667085] leading-relaxed">
          Defensive passive analyzer only. Never sends attack payloads or modifies remote sites.
        </div>
      </aside>

      {/* Mobile navigation drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="fixed inset-0 bg-[#101828]/40"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="fixed inset-y-0 left-0 w-64 bg-white border-r border-[#E4E7EC] flex flex-col">
            <div className="flex h-14 items-center justify-between border-b border-[#E4E7EC] px-4">
              <div className="flex items-center gap-2">
                <div className="flex h-7 w-7 items-center justify-center rounded-md bg-[#0F4C81] text-white">
                  <Shield className="h-4 w-4" aria-hidden="true" />
                </div>
                <span className="font-display text-sm font-bold text-[#101828]">SiteGuard</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="rounded-md p-1.5 text-[#475467] hover:bg-[#F2F4F7]"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Mobile navigation">
              {NAV_ITEMS.map(({ key, label, Icon }) => {
                const active = view === key;
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => handleNavSelect(key)}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-[#EEF4FA] text-[#0F4C81]'
                        : 'text-[#475467] hover:bg-[#F9FAFB]'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main area */}
      <div className="flex-1 lg:pl-60 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 flex h-14 lg:h-16 items-center justify-between gap-4 border-b border-[#E4E7EC] bg-white px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md p-1.5 text-[#475467] hover:bg-[#F2F4F7] lg:hidden shrink-0"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-[#667085] hidden sm:inline whitespace-nowrap">SiteGuard</span>
              <span className="text-[#D0D5DD] hidden sm:inline" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-[#101828] truncate">{activeNavTitle}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setView(view === 'analyzer' ? 'fixes' : 'analyzer')}
            className="rounded-lg border border-[#D0D5DD] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] transition-colors hover:bg-[#F9FAFB] whitespace-nowrap shrink-0 cursor-pointer"
          >
            {view === 'analyzer' ? 'Fix Templates' : 'New Check'}
          </button>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8 max-w-6xl w-full mx-auto">
          {view === 'analyzer' && (
            <div className="space-y-6">
              <section className="rounded-xl border border-[#E4E7EC] bg-white p-6">
                <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
                  <div>
                    <h1 className="font-display text-2xl font-semibold text-[#101828]">
                      Website Security Posture Check
                    </h1>
                    <p className="mt-1 text-sm text-[#475467] max-w-2xl">
                      Inspect public HTTPS encryption, TLS certificates, security headers, cookie flags, and DNS email records — or paste raw headers to evaluate offline.
                    </p>
                  </div>

                  <div className="flex items-center gap-1 rounded-lg bg-[#F2F4F7] p-1 self-start shrink-0" role="tablist" aria-label="Check input mode">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={inputMode === 'url'}
                      onClick={() => {
                        setInputMode('url');
                        setErrorMsg(null);
                        setErrorHint(null);
                      }}
                      className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        inputMode === 'url'
                          ? 'bg-white text-[#101828] shadow-xs'
                          : 'text-[#475467] hover:text-[#101828]'
                      }`}
                    >
                      Live URL
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={inputMode === 'headers'}
                      onClick={() => {
                        setInputMode('headers');
                        setErrorMsg(null);
                        setErrorHint(null);
                      }}
                      className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        inputMode === 'headers'
                          ? 'bg-white text-[#101828] shadow-xs'
                          : 'text-[#475467] hover:text-[#101828]'
                      }`}
                    >
                      Paste Headers
                    </button>
                  </div>
                </div>

                {inputMode === 'url' ? (
                  <form onSubmit={handleLiveCheck} className="mt-5 flex flex-col gap-3 sm:flex-row">
                    <div className="flex-1">
                      <label htmlFor="target-url" className="sr-only">
                        Website URL
                      </label>
                      <input
                        id="target-url"
                        type="text"
                        value={urlInput}
                        onChange={(e) => setUrlInput(e.target.value)}
                        placeholder="https://tonmaster.online"
                        className="w-full rounded-lg border border-[#D0D5DD] bg-white px-3.5 py-2.5 font-mono text-sm text-[#101828] placeholder:text-[#667085] focus:border-[#0F4C81] focus:outline-none focus:ring-2 focus:ring-[#0F4C81]/15"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={loading}
                      className="inline-flex items-center justify-center gap-2 rounded-lg bg-[#0F4C81] px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#0D3F6B] disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Search className="h-4 w-4" aria-hidden="true" />
                      <span>{loading ? 'Checking…' : 'Check Website'}</span>
                    </button>
                  </form>
                ) : (
                  <form onSubmit={handlePasteAnalyze} className="mt-5 space-y-3">
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                      <label htmlFor="paste-domain" className="text-xs font-medium text-[#344054]">
                        Site URL (for protocol context)
                      </label>
                      <div className="flex items-center gap-3 text-xs">
                        <button
                          type="button"
                          onClick={() => setRawHeadersInput(SAMPLE_PASTE_HEADERS)}
                          className="font-medium text-[#0F4C81] hover:underline cursor-pointer"
                        >
                          Fill basic example
                        </button>
                        <button
                          type="button"
                          onClick={() => setRawHeadersInput(SAMPLE_STRONG_HEADERS)}
                          className="font-medium text-[#0F4C81] hover:underline cursor-pointer"
                        >
                          Fill hardened example
                        </button>
                      </div>
                    </div>
                    <input
                      id="paste-domain"
                      type="text"
                      value={pasteDomainInput}
                      onChange={(e) => setPasteDomainInput(e.target.value)}
                      placeholder="https://tonmaster.online"
                      className="w-full rounded-lg border border-[#D0D5DD] bg-white px-3.5 py-2 font-mono text-xs text-[#101828] focus:border-[#0F4C81] focus:outline-none focus:ring-2 focus:ring-[#0F4C81]/15"
                    />
                    <div>
                      <label htmlFor="raw-headers" className="block text-xs font-medium text-[#344054] mb-1.5">
                        Raw HTTP Response Headers
                      </label>
                      <textarea
                        id="raw-headers"
                        rows={6}
                        value={rawHeadersInput}
                        onChange={(e) => setRawHeadersInput(e.target.value)}
                        placeholder={'HTTP/2 200 OK\nserver: cloudflare\nx-content-type-options: nosniff\n...'}
                        className="w-full rounded-lg border border-[#D0D5DD] bg-white px-3.5 py-2.5 font-mono text-xs text-[#101828] placeholder:text-[#667085] focus:border-[#0F4C81] focus:outline-none focus:ring-2 focus:ring-[#0F4C81]/15"
                      />
                    </div>
                    <div className="flex items-center justify-end gap-3">
                      <button
                        type="submit"
                        className="inline-flex items-center gap-2 rounded-lg bg-[#0F4C81] px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#0D3F6B] whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Analyze Headers
                      </button>
                    </div>
                  </form>
                )}

                {errorMsg && (
                  <div
                    role="alert"
                    className="mt-4 flex items-start gap-3 rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-sm text-[#991B1B]"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <div className="min-w-0">
                      <p className="font-medium">{errorMsg}</p>
                      {errorHint && <p className="mt-1 text-xs text-[#7F1D1D]">{errorHint}</p>}
                      {inputMode === 'url' && (
                        <button
                          type="button"
                          onClick={() => setInputMode('headers')}
                          className="mt-2 text-xs font-semibold underline cursor-pointer"
                        >
                          Switch to Paste Headers
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </section>

              {loading && (
                <section className="rounded-xl border border-[#E4E7EC] bg-white p-6 animate-pulse" aria-label="Loading security report">
                  <div className="flex items-center gap-5">
                    <div className="h-[104px] w-[104px] rounded-full bg-[#EAECF0]" />
                    <div className="space-y-2.5 flex-1">
                      <div className="h-3 w-40 rounded bg-[#EAECF0]" />
                      <div className="h-6 w-56 rounded bg-[#EAECF0]" />
                      <div className="h-3 w-72 rounded bg-[#EAECF0]" />
                    </div>
                  </div>
                  <div className="mt-6 space-y-3 border-t border-[#EAECF0] pt-5">
                    <div className="h-10 w-full rounded bg-[#F2F4F7]" />
                    <div className="h-10 w-full rounded bg-[#F2F4F7]" />
                    <div className="h-10 w-full rounded bg-[#F2F4F7]" />
                  </div>
                </section>
              )}

              {!loading && activeReport && (
                <ReportView
                  key={activeReport.id}
                  report={activeReport}
                  onGoToChecklist={() => setView('checklist')}
                />
              )}

              {!loading && !activeReport && (
                <section className="rounded-xl border border-[#E4E7EC] bg-white p-8">
                  <div className="max-w-2xl">
                    <h2 className="font-display text-lg font-semibold text-[#101828]">
                      What this passive check verifies
                    </h2>
                    <div className="mt-4 grid gap-4 sm:grid-cols-2 text-sm text-[#475467]">
                      <div>
                        <p className="font-medium text-[#101828]">Transport & TLS</p>
                        <p className="mt-0.5 text-xs leading-relaxed">
                          HTTPS enforcement, HTTP-to-HTTPS redirect, TLS protocol version, certificate expiry, and HSTS policy.
                        </p>
                      </div>
                      <div>
                        <p className="font-medium text-[#101828]">Browser Security Headers</p>
                        <p className="mt-0.5 text-xs leading-relaxed">
                          CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and COOP.
                        </p>
                      </div>
                      <div>
                        <p className="font-medium text-[#101828]">Cookies & Exposure</p>
                        <p className="mt-0.5 text-xs leading-relaxed">
                          Secure, HttpOnly, and SameSite cookie attributes plus server software version header leakage.
                        </p>
                      </div>
                      <div>
                        <p className="font-medium text-[#101828]">Email Spoofing DNS</p>
                        <p className="mt-0.5 text-xs leading-relaxed">
                          Passive lookup for SPF and DMARC TXT records protecting your domain from impersonation.
                        </p>
                      </div>
                    </div>

                    <div className="mt-6 flex flex-wrap items-center gap-3 border-t border-[#EAECF0] pt-5">
                      <span className="text-xs text-[#667085]">Preview a sample report:</span>
                      <button
                        type="button"
                        onClick={() => handleLoadSample('weak')}
                        className="rounded-lg border border-[#D0D5DD] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#F9FAFB] cursor-pointer"
                      >
                        Unconfigured Example
                      </button>
                      <button
                        type="button"
                        onClick={() => handleLoadSample('strong')}
                        className="rounded-lg border border-[#D0D5DD] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#F9FAFB] cursor-pointer"
                      >
                        Hardened Example
                      </button>
                    </div>
                  </div>
                </section>
              )}
            </div>
          )}

          {view === 'checklist' && (
            <ChecklistView
              checkedIds={checkedIds}
              onToggle={handleToggleChecklist}
              onReset={() => setCheckedIds([])}
            />
          )}

          {view === 'fixes' && <FixesView />}

          {view === 'history' && (
            <HistoryView
              reports={history}
              onSelect={(r) => {
                setActiveReport(r);
                setView('analyzer');
              }}
              onDelete={(id) => {
                setHistory((prev) => prev.filter((item) => item.id !== id));
                if (activeReport?.id === id) setActiveReport(null);
              }}
              onClearAll={() => {
                setHistory([]);
                setActiveReport(null);
              }}
              onStartCheck={() => setView('analyzer')}
            />
          )}
        </main>
      </div>
    </div>
  );
}
