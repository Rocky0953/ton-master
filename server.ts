import express from 'express';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { createServer as createViteServer } from 'vite';
import type { DnsDetails, TlsDetails } from './src/types/security';
import {
  evaluateSecurityReport,
  isBlockedIpAddress,
  normalizeTargetUrl,
} from './src/utils/securityChecks';

const PORT = Number(process.env.PORT) || 3000;
const REQUEST_TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 3;

// Simple in-memory per-IP rate limiter for passive checks
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
const RATE_LIMIT_MAX = 20;
const RATE_LIMIT_WINDOW_MS = 60_000;

function checkRateLimit(clientKey: string): boolean {
  const now = Date.now();
  const entry = rateBuckets.get(clientKey);
  if (!entry || entry.resetAt <= now) {
    rateBuckets.set(clientKey, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }
  if (entry.count >= RATE_LIMIT_MAX) {
    return false;
  }
  entry.count += 1;
  return true;
}

interface ValidatedHost {
  ip: string;
  family: 4 | 6;
}

async function resolvePublicHost(hostname: string): Promise<ValidatedHost> {
  if (net.isIP(hostname)) {
    if (isBlockedIpAddress(hostname)) {
      throw new Error('Private, loopback, and internal IP addresses are blocked.');
    }
    return { ip: hostname, family: net.isIP(hostname) === 6 ? 6 : 4 };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error(`Could not resolve DNS for ${hostname}.`);
  }

  if (!records || records.length === 0) {
    throw new Error(`No DNS records found for ${hostname}.`);
  }

  // Reject if ANY returned IP belongs to a private/internal/reserved range (prevents DNS rebinding/multi-record bypass)
  for (const record of records) {
    if (isBlockedIpAddress(record.address)) {
      throw new Error(`Target resolves to a restricted address range and was blocked.`);
    }
  }

  const chosen = records[0];
  return { ip: chosen.address, family: chosen.family === 6 ? 6 : 4 };
}

interface RawFetchResponse {
  statusCode: number;
  headers: Record<string, string>;
  setCookies: string[];
  location?: string;
}

function fetchHeadersPinned(
  url: URL,
  validated: ValidatedHost,
  method: 'HEAD' | 'GET',
): Promise<RawFetchResponse> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:';
    const lib = isHttps ? https : http;
    const defaultPort = isHttps ? 443 : 80;
    const port = url.port ? Number(url.port) : defaultPort;

    if (port !== 80 && port !== 443) {
      return reject(new Error('Only standard web ports (80 and 443) are checked.'));
    }

    const req = lib.request(
      {
        host: validated.ip,
        port,
        path: `${url.pathname || '/'}${url.search || ''}`,
        method,
        servername: isHttps ? url.hostname : undefined,
        timeout: REQUEST_TIMEOUT_MS,
        headers: {
          Host: url.host,
          'User-Agent': 'SiteGuard-PassiveHeaderCheck/1.0',
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
          Connection: 'close',
        },
        // Connect strictly to the pre-validated IP address to prevent DNS rebinding SSRF
        lookup: (_hostname, _opts, cb) => {
          cb(null, validated.ip, validated.family);
        },
        rejectUnauthorized: true,
      },
      (res) => {
        const flatHeaders: Record<string, string> = {};
        const setCookies: string[] = [];

        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          const lower = k.toLowerCase();
          if (lower === 'set-cookie') {
            if (Array.isArray(v)) setCookies.push(...v);
            else setCookies.push(v);
            continue;
          }
          flatHeaders[lower] = Array.isArray(v) ? v.join(', ') : v;
        }

        const locationHeader = res.headers.location;
        const location = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
        const statusCode = res.statusCode ?? 0;

        // Immediately discard any response body — we only inspect headers passively
        res.destroy();
        resolve({ statusCode, headers: flatHeaders, setCookies, location });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error('Request timed out while waiting for headers.'));
    });
    req.on('error', (err) => {
      reject(err);
    });
    req.end();
  });
}

async function fetchWithSafeRedirects(startUrl: URL): Promise<{
  finalUrl: string;
  redirectChain: string[];
  response: RawFetchResponse;
}> {
  let currentUrl = startUrl;
  const redirectChain: string[] = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const validated = await resolvePublicHost(currentUrl.hostname);
    let response: RawFetchResponse;

    try {
      response = await fetchHeadersPinned(currentUrl, validated, 'HEAD');
      // Some servers return 403/405 for HEAD; retry once with passive GET header read
      if (response.statusCode === 405 || response.statusCode === 403 || response.statusCode === 400) {
        response = await fetchHeadersPinned(currentUrl, validated, 'GET');
      }
    } catch (err) {
      // Allow TLS inspection even if strict HTTPS fails so we can surface honest cert errors
      throw err;
    }

    const isRedirect =
      response.statusCode >= 300 &&
      response.statusCode < 400 &&
      typeof response.location === 'string' &&
      response.location.length > 0;

    if (!isRedirect || hop === MAX_REDIRECTS) {
      return {
        finalUrl: currentUrl.toString(),
        redirectChain,
        response,
      };
    }

    let nextUrl: URL;
    try {
      nextUrl = new URL(response.location!, currentUrl);
    } catch {
      return {
        finalUrl: currentUrl.toString(),
        redirectChain,
        response,
      };
    }

    if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
      throw new Error('Redirect to a non-HTTP(S) scheme was blocked.');
    }

    const nextNormalized = normalizeTargetUrl(nextUrl.toString());
    if (!nextNormalized.ok) {
      throw new Error(`Redirect target blocked: ${nextNormalized.error}`);
    }

    redirectChain.push(nextNormalized.normalized);
    currentUrl = nextNormalized.url;
  }

  throw new Error('Too many redirects.');
}

async function checkHttpRedirectsToHttps(hostname: string): Promise<boolean | undefined> {
  try {
    const httpUrl = new URL(`http://${hostname}/`);
    const validated = await resolvePublicHost(hostname);
    const res = await fetchHeadersPinned(httpUrl, validated, 'HEAD');
    if (res.statusCode >= 300 && res.statusCode < 400 && res.location) {
      const target = new URL(res.location, httpUrl);
      return target.protocol === 'https:';
    }
    if (res.statusCode >= 200 && res.statusCode < 300) {
      return false;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

async function inspectTlsCertificate(hostname: string): Promise<TlsDetails> {
  let validated: ValidatedHost;
  try {
    validated = await resolvePublicHost(hostname);
  } catch (err) {
    return {
      available: false,
      error: err instanceof Error ? err.message : 'Host validation failed.',
    };
  }

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: validated.ip,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() ?? undefined;
          const authorized = socket.authorized;
          const authError = socket.authorizationError
            ? String(socket.authorizationError)
            : undefined;

          if (!cert || Object.keys(cert).length === 0) {
            socket.end();
            return resolve({ available: false, error: 'No TLS certificate presented.' });
          }

          const validToDate = cert.valid_to ? new Date(cert.valid_to) : undefined;
          const daysRemaining = validToDate
            ? Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : undefined;

          const firstStr = (val?: string | string[]): string =>
            Array.isArray(val) ? (val[0] ?? '') : (val ?? '');
          const issuerName =
            (firstStr(cert.issuer?.O) || firstStr(cert.issuer?.CN)).trim() ||
            'Certificate Authority';
          const subjectName = (firstStr(cert.subject?.CN) || hostname).trim();

          socket.end();
          resolve({
            available: true,
            authorized,
            protocol,
            issuer: issuerName,
            subject: subjectName,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            error: authorized ? undefined : authError,
          });
        } catch (err) {
          socket.end();
          resolve({
            available: false,
            error: err instanceof Error ? err.message : 'TLS inspection failed.',
          });
        }
      },
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ available: false, error: 'TLS handshake timed out.' });
    });
    socket.on('error', (err) => {
      resolve({ available: false, error: err.message });
    });
  });
}

async function inspectDnsPosture(hostname: string): Promise<DnsDetails> {
  const rootDomain = hostname.replace(/^www\./i, '');
  let spfRecord: string | undefined;
  let dmarcRecord: string | undefined;
  let hasMx = false;

  try {
    const txtRecords = await dns.resolveTxt(rootDomain);
    for (const chunks of txtRecords) {
      const value = chunks.join('');
      if (value.toLowerCase().startsWith('v=spf1')) {
        spfRecord = value;
        break;
      }
    }
  } catch {
    // Missing TXT records are handled cleanly
  }

  try {
    const dmarcRecords = await dns.resolveTxt(`_dmarc.${rootDomain}`);
    for (const chunks of dmarcRecords) {
      const value = chunks.join('');
      if (value.toLowerCase().startsWith('v=dmarc1')) {
        dmarcRecord = value;
        break;
      }
    }
  } catch {
    // Missing DMARC record is handled cleanly
  }

  try {
    const mx = await dns.resolveMx(rootDomain);
    hasMx = mx.length > 0;
  } catch {
    hasMx = false;
  }

  return { checked: true, spfRecord, dmarcRecord, hasMx };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '32kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  app.post('/api/check', async (req, res) => {
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    if (!checkRateLimit(clientIp)) {
      return res.status(429).json({
        error: 'Too many checks in a short window. Please wait a minute and try again.',
      });
    }

    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const normalized = normalizeTargetUrl(rawUrl);
    if (!normalized.ok) {
      return res.status(400).json({ error: normalized.error });
    }

    try {
      const [fetchOutcome, tlsInfo, dnsInfo, redirectsHttpToHttps] = await Promise.all([
        fetchWithSafeRedirects(normalized.url),
        inspectTlsCertificate(normalized.hostname),
        inspectDnsPosture(normalized.hostname),
        checkHttpRedirectsToHttps(normalized.hostname),
      ]);

      const report = evaluateSecurityReport({
        targetUrl: normalized.normalized,
        finalUrl: fetchOutcome.finalUrl,
        source: 'live',
        statusCode: fetchOutcome.response.statusCode,
        headers: fetchOutcome.response.headers,
        setCookies: fetchOutcome.response.setCookies,
        redirectChain: fetchOutcome.redirectChain,
        redirectsHttpToHttps,
        tls: tlsInfo,
        dns: dnsInfo,
      });

      return res.json(report);
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : 'Unable to reach the target website from this environment.';
      return res.status(502).json({
        error: message,
        code: 'TARGET_UNREACHABLE',
        hint: 'If outbound network access is restricted here, copy your headers with curl -sI https://tonmaster.online and use Paste Headers.',
      });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SiteGuard server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
