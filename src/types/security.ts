export type CheckStatus = 'pass' | 'warn' | 'missing' | 'info';

export type CheckCategory =
  | 'Transport & TLS'
  | 'Security Headers'
  | 'Cookies & Sessions'
  | 'Exposure & Leakage'
  | 'DNS & Email';

export type ConfigPlatform = 'nginx' | 'apache' | 'express' | 'cloudflare';

export interface SecurityCheckItem {
  id: string;
  title: string;
  headerKey?: string;
  category: CheckCategory;
  status: CheckStatus;
  weight: number;
  earned: number;
  observed: string;
  summary: string;
  recommendation: string;
  snippets: Partial<Record<ConfigPlatform, string>>;
}

export interface TlsDetails {
  available: boolean;
  authorized?: boolean;
  protocol?: string;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  error?: string;
}

export interface DnsDetails {
  checked: boolean;
  spfRecord?: string;
  dmarcRecord?: string;
  hasMx?: boolean;
}

export interface SecurityReport {
  id: string;
  targetUrl: string;
  hostname: string;
  finalUrl: string;
  source: 'live' | 'pasted' | 'sample';
  checkedAt: string;
  statusCode?: number;
  redirectChain: string[];
  redirectsHttpToHttps?: boolean;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  counts: {
    pass: number;
    warn: number;
    missing: number;
    info: number;
  };
  tls?: TlsDetails;
  dns?: DnsDetails;
  rawHeaders: Record<string, string>;
  setCookies: string[];
  checks: SecurityCheckItem[];
}

export interface ChecklistItem {
  id: string;
  category: string;
  title: string;
  description: string;
  priority: 'Essential' | 'High' | 'Recommended';
}
