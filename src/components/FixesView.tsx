import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { ConfigPlatform } from '../types/security';
import { PLATFORM_FULL_CONFIGS } from '../utils/hardeningData';

const PLATFORMS: ConfigPlatform[] = ['nginx', 'apache', 'express', 'cloudflare'];

export function FixesView() {
  const [selected, setSelected] = useState<ConfigPlatform>('nginx');
  const [copied, setCopied] = useState(false);

  const active = PLATFORM_FULL_CONFIGS[selected];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(active.code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard may be restricted
    }
  };

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-[#E4E7EC] bg-white p-6">
        <h1 className="font-display text-2xl font-semibold text-[#101828]">
          Server Header Templates
        </h1>
        <p className="mt-1 text-sm text-[#475467] max-w-2xl">
          Apply these baseline HTTP security headers on your web server or CDN to protect visitors against clickjacking, protocol downgrades, and script injection. Test in staging first if your site loads third-party scripts or embeds.
        </p>

        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 rounded-lg bg-[#F2F4F7] p-1 overflow-x-auto" role="tablist" aria-label="Select server platform">
            {PLATFORMS.map((plat) => (
              <button
                key={plat}
                type="button"
                role="tab"
                aria-selected={selected === plat}
                onClick={() => {
                  setSelected(plat);
                  setCopied(false);
                }}
                className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  selected === plat
                    ? 'bg-white text-[#101828] shadow-xs'
                    : 'text-[#475467] hover:text-[#101828]'
                }`}
              >
                {PLATFORM_FULL_CONFIGS[plat].label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#0F4C81] px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-[#0D3F6B] whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copied ? 'Copied Config' : 'Copy Template'}</span>
          </button>
        </div>

        <div className="mt-5 rounded-lg border border-[#E4E7EC] overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E4E7EC] bg-[#F9FAFB] px-4 py-2.5">
            <span className="font-mono text-xs font-medium text-[#344054]">{active.filename}</span>
            <span className="text-xs text-[#667085]">{active.description}</span>
          </div>
          <pre className="overflow-x-auto bg-white p-4 font-mono text-xs text-[#101828] leading-relaxed">
            <code>{active.code}</code>
          </pre>
        </div>
      </section>

      <section className="rounded-xl border border-[#E4E7EC] bg-white p-6">
        <h2 className="font-display text-base font-semibold text-[#101828]">
          Quick Command to Inspect Headers Yourself
        </h2>
        <p className="mt-1 text-sm text-[#475467]">
          Run this read-only command in your terminal to grab live response headers from any website you own and paste them into the Analyzer.
        </p>
        <pre className="mt-3 overflow-x-auto rounded-lg border border-[#E4E7EC] bg-[#F9FAFB] px-4 py-3 font-mono text-xs text-[#101828]">
          <code>curl -sI https://tonmaster.online</code>
        </pre>
      </section>
    </div>
  );
}
