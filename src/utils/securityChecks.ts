import type {
  CheckCategory,
  CheckStatus,
  ConfigPlatform,
  DnsDetails,
  SecurityCheckItem,
  SecurityReport,
  TlsDetails,
} from '../types/security';

export interface NormalizeResult {
  ok: true;
  url: URL;
  normalized: string;
  hostname: string;
}

export interface NormalizeError {
  ok: false;
  error: string;
}

export function normalizeTargetUrl(rawInput: string): NormalizeResult | NormalizeError {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { ok: false, error: 'Please enter a website URL or domain name.' };
  }

  if (/\s/.test(trimmed)) {
    return { ok: false, error: 'URL cannot contain spaces.' };
  }

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  const candidate = hasScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, error: 'Enter a valid domain such as https://tonmaster.online.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only HTTP and HTTPS URLs are supported.' };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || hostname.length > 253) {
    return { ok: false, error: 'Hostname is missing or too long.' };
  }

  if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    return { ok: false, error: 'Local and internal hostnames cannot be checked remotely.' };
  }

  if (!hostname.includes('.')) {
    return { ok: false, error: 'Please enter a full domain name including its extension (e.g., .com, .online).' };
  }

  parsed.hash = '';
  return {
    ok: true,
    url: parsed,
    normalized: parsed.toString(),
    hostname,
  };
}

function parseIpv4Octets(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

export function isBlockedIpAddress(ipInput: string): boolean {
  const ip = ipInput.trim().toLowerCase().split('%')[0];
  if (!ip) return true;

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (mapped.includes('.')) {
      return isBlockedIpAddress(mapped);
    }
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isBlockedIpAddress(ipv4);
      }
    }
  }

  // IPv4 checks
  const v4 = parseIpv4Octets(ip);
  if (v4) {
    const [a, b] = v4;
    if (a === 0) return true; // Unspecified 0.0.0.0/8
    if (a === 10) return true; // RFC1918 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 127) return true; // Loopback 127.0.0.0/8
    if (a === 169 && b === 254) return true; // Link-local & cloud metadata 169.254.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
    if (a === 192 && b === 0 && v4[2] === 0) return true; // IETF protocol 192.0.0.0/24
    if (a === 192 && b === 0 && v4[2] === 2) return true; // TEST-NET-1
    if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
    if (a === 198 && b === 51 && v4[2] === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && v4[2] === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  // IPv6 checks
  if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') {
    return true;
  }
  // Unique local fc00::/7 (fc.. or fd..)
  if (/^f[cd][0-9a-f]{2}:/.test(ip) || /^f[cd][0-9a-f]{0,2}$/.test(ip.split(':')[0])) {
    if (/^f[cd]/.test(ip)) return true;
  }
  // Link-local fe80::/10 (fe80..febf)
  if (/^fe[89ab][0-9a-f]:/.test(ip)) return true;
  // Multicast ff00::/8
  if (ip.startsWith('ff')) return true;

  // Reject malformed non-IP strings
  if (!ip.includes(':')) return true;

  return false;
}

export interface ParsedRawHeaders {
  statusCode?: number;
  headers: Record<string, string>;
  setCookies: string[];
}

export function parseRawHeaders(raw: string): ParsedRawHeaders {
  const headers: Record<string, string> = {};
  const setCookies: string[] = [];
  let statusCode: number | undefined;

  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const statusMatch = /^HTTP\/\d(?:\.\d)?\s+(\d{3})\b/i.exec(trimmed);
    if (statusMatch) {
      statusCode = Number(statusMatch[1]);
      continue;
    }

    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;

    const key = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const value = trimmed.slice(colonIdx + 1).trim();
    if (!key) continue;

    if (key === 'set-cookie') {
      if (value) setCookies.push(value);
      continue;
    }

    if (headers[key]) {
      headers[key] = `${headers[key]}, ${value}`;
    } else {
      headers[key] = value;
    }
  }

  return { statusCode, headers, setCookies };
}

export function computeGrade(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export interface EvaluateInput {
  targetUrl: string;
  finalUrl?: string;
  source: 'live' | 'pasted' | 'sample';
  statusCode?: number;
  headers: Record<string, string>;
  setCookies?: string[];
  redirectChain?: string[];
  redirectsHttpToHttps?: boolean;
  tls?: TlsDetails;
  dns?: DnsDetails;
  checkedAt?: string;
}

function makeSnippetMap(
  headerName: string,
  value: string,
  expressLine?: string,
): Partial<Record<ConfigPlatform, string>> {
  return {
    nginx: `add_header ${headerName} "${value}" always;`,
    apache: `Header always set ${headerName} "${value}"`,
    cloudflare: `/*\n  ${headerName}: ${value}`,
    express:
      expressLine ??
      `app.use((req, res, next) => {\n  res.setHeader('${headerName}', '${value}');\n  next();\n});`,
  };
}

function analyzeCookies(setCookies: string[]): {
  status: CheckStatus;
  earned: number;
  weight: number;
  observed: string;
  summary: string;
  recommendation: string;
} {
  const weight = 10;
  if (setCookies.length === 0) {
    return {
      status: 'info',
      earned: weight,
      weight,
      observed: 'No Set-Cookie headers observed on the initial response.',
      summary: 'No cookies were issued on the root page. Verify login/session cookies separately.',
      recommendation:
        'Ensure all session and authentication cookies include Secure, HttpOnly, and SameSite=Lax (or Strict).',
    };
  }

  const issues: string[] = [];
  for (const rawCookie of setCookies) {
    const parts = rawCookie.split(';').map((p) => p.trim());
    const nameValue = parts[0] || '';
    const eqIdx = nameValue.indexOf('=');
    const cookieName = eqIdx > 0 ? nameValue.slice(0, eqIdx).trim() : nameValue || 'unnamed';
    const attrs = new Set(parts.slice(1).map((p) => p.toLowerCase().split('=')[0].trim()));
    const sameSitePart = parts.slice(1).find((p) => p.toLowerCase().startsWith('samesite='));
    const sameSiteVal = sameSitePart ? sameSitePart.split('=')[1]?.trim().toLowerCase() : undefined;

    if (!attrs.has('secure')) {
      issues.push(`${cookieName} missing Secure`);
    }
    if (!attrs.has('httponly')) {
      issues.push(`${cookieName} missing HttpOnly`);
    }
    if (!sameSiteVal) {
      issues.push(`${cookieName} missing SameSite`);
    } else if (sameSiteVal === 'none' && !attrs.has('secure')) {
      issues.push(`${cookieName} uses SameSite=None without Secure`);
    }
  }

  if (issues.length === 0) {
    return {
      status: 'pass',
      earned: weight,
      weight,
      observed: `${setCookies.length} cookie(s) include Secure, HttpOnly, and SameSite attributes.`,
      summary: 'Observed cookies apply standard browser protections against theft and CSRF.',
      recommendation: 'Keep these flags enforced on every authenticated and sensitive cookie.',
    };
  }

  const earned = issues.length <= 2 ? 5 : 2;
  return {
    status: issues.length <= 2 ? 'warn' : 'missing',
    earned,
    weight,
    observed: issues.slice(0, 4).join('; '),
    summary:
      'One or more cookies omit key safety flags, raising exposure to interception, script access, or CSRF.',
    recommendation:
      'Set Secure, HttpOnly, and SameSite=Lax (or Strict) on every cookie issued by the server.',
  };
}

export function evaluateSecurityReport(input: EvaluateInput): SecurityReport {
  const normalizedResult = normalizeTargetUrl(input.targetUrl);
  const finalUrl = input.finalUrl ?? (normalizedResult.ok ? normalizedResult.normalized : input.targetUrl);
  const hostname = normalizedResult.ok ? normalizedResult.hostname : input.targetUrl;

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.headers)) {
    headers[k.toLowerCase()] = v;
  }

  const setCookies = input.setCookies ?? [];
  const isHttps = finalUrl.toLowerCase().startsWith('https://');
  const checks: SecurityCheckItem[] = [];

  // 1. HTTPS / Transport
  checks.push({
    id: 'https-transport',
    title: 'HTTPS Encryption & Redirect',
    category: 'Transport & TLS',
    status: isHttps
      ? input.redirectsHttpToHttps === false
        ? 'warn'
        : 'pass'
      : 'missing',
    weight: 15,
    earned: isHttps ? (input.redirectsHttpToHttps === false ? 10 : 15) : 0,
    observed: isHttps
      ? input.redirectsHttpToHttps === true
        ? 'HTTPS active; HTTP redirects cleanly to HTTPS.'
        : input.redirectsHttpToHttps === false
          ? 'HTTPS active, but plain HTTP did not redirect to HTTPS.'
          : 'Response uses HTTPS transport.'
      : 'Site responded over unencrypted HTTP.',
    summary: isHttps
      ? input.redirectsHttpToHttps === false
        ? 'Users typing http:// directly may send initial requests unencrypted.'
        : 'Traffic between visitors and the server is encrypted in transit.'
      : 'Unencrypted HTTP allows eavesdropping and tampering on public networks.',
    recommendation:
      'Serve all traffic exclusively over HTTPS and configure a permanent 301 redirect from HTTP port 80 to HTTPS.',
    snippets: {
      nginx: `server {\n  listen 80;\n  server_name ${hostname};\n  return 301 https://$host$request_uri;\n}`,
      apache: `RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]`,
      cloudflare: 'Enable "Always Use HTTPS" in SSL/TLS -> Edge Certificates.',
      express: `app.use((req, res, next) => {\n  if (req.headers['x-forwarded-proto'] === 'http') {\n    return res.redirect(301, \`https://\${req.headers.host}\${req.url}\`);\n  }\n  next();\n});`,
    },
  });

  // 2. TLS Certificate (when live TLS details are available)
  if (input.tls) {
    let tlsStatus: CheckStatus = 'info';
    let tlsEarned = 10;
    let observed = 'TLS handshake details unavailable.';
    let summary = 'Could not confirm TLS certificate metadata.';

    if (input.tls.available) {
      const days = input.tls.daysRemaining ?? 0;
      const proto = input.tls.protocol ?? 'unknown';
      const modernProto = proto === 'TLSv1.3' || proto === 'TLSv1.2';

      if (!input.tls.authorized) {
        tlsStatus = 'missing';
        tlsEarned = 0;
        observed = `Certificate untrusted (${input.tls.error ?? 'validation failed'}) · ${proto}`;
        summary = 'Browsers will display a severe security warning because the certificate chain is invalid.';
      } else if (days <= 7) {
        tlsStatus = 'missing';
        tlsEarned = 2;
        observed = `Expires in ${days} day(s) · ${proto} · ${input.tls.issuer ?? 'Unknown CA'}`;
        summary = 'Certificate is dangerously close to expiry and may cause an outage.';
      } else if (days < 21 || !modernProto) {
        tlsStatus = 'warn';
        tlsEarned = 6;
        observed = `Valid (${days} days left) · ${proto} · ${input.tls.issuer ?? 'Unknown CA'}`;
        summary = !modernProto
          ? 'An older TLS protocol version was negotiated. Prefer TLS 1.2 or TLS 1.3.'
          : 'Certificate expires soon; verify automated renewal is working.';
      } else {
        tlsStatus = 'pass';
        tlsEarned = 10;
        observed = `Valid (${days} days left) · ${proto} · ${input.tls.issuer ?? 'Unknown CA'}`;
        summary = 'Certificate is trusted, up to date, and negotiates a modern TLS protocol.';
      }
    } else if (isHttps) {
      tlsStatus = 'info';
      tlsEarned = 5;
      observed = input.tls.error ?? 'Certificate could not be inspected directly.';
    }

    checks.push({
      id: 'tls-certificate',
      title: 'TLS Certificate & Protocol',
      category: 'Transport & TLS',
      status: tlsStatus,
      weight: 10,
      earned: tlsEarned,
      observed,
      summary,
      recommendation:
        'Use automated certificate renewal (such as Let’s Encrypt or Cloudflare SSL) and disable TLS 1.0/1.1.',
      snippets: {
        nginx: `ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers on;`,
        apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`,
        cloudflare: 'Set Minimum TLS Version to TLS 1.2 in SSL/TLS -> Edge Certificates.',
      },
    });
  }

  // 3. HSTS
  const hsts = headers['strict-transport-security'];
  if (!hsts) {
    checks.push({
      id: 'hsts',
      title: 'HTTP Strict Transport Security (HSTS)',
      headerKey: 'Strict-Transport-Security',
      category: 'Transport & TLS',
      status: 'missing',
      weight: 12,
      earned: 0,
      observed: 'Header not present',
      summary: 'Without HSTS, browsers can be downgraded to plain HTTP on first visit or unsafe Wi-Fi.',
      recommendation:
        'Send Strict-Transport-Security with a max-age of at least 1 year (31536000 seconds) and includeSubDomains.',
      snippets: makeSnippetMap(
        'Strict-Transport-Security',
        'max-age=31536000; includeSubDomains; preload',
        `app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true, preload: true }));`,
      ),
    });
  } else {
    const maxAgeMatch = /max-age=(\d+)/i.exec(hsts);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const hasSub = /includesubdomains/i.test(hsts);
    const strong = maxAge >= 15552000;
    checks.push({
      id: 'hsts',
      title: 'HTTP Strict Transport Security (HSTS)',
      headerKey: 'Strict-Transport-Security',
      category: 'Transport & TLS',
      status: strong && hasSub ? 'pass' : 'warn',
      weight: 12,
      earned: strong && hasSub ? 12 : strong ? 9 : 6,
      observed: hsts,
      summary:
        strong && hasSub
          ? 'Browsers are instructed to always connect over HTTPS, including subdomains.'
          : 'HSTS is enabled, though a longer max-age (31536000+) and includeSubDomains are recommended.',
      recommendation: 'Set max-age=31536000; includeSubDomains once all subdomains support HTTPS.',
      snippets: makeSnippetMap(
        'Strict-Transport-Security',
        'max-age=31536000; includeSubDomains; preload',
        `app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true, preload: true }));`,
      ),
    });
  }

  // 4. Content-Security-Policy (CSP)
  const csp = headers['content-security-policy'];
  if (!csp) {
    checks.push({
      id: 'csp',
      title: 'Content Security Policy (CSP)',
      headerKey: 'Content-Security-Policy',
      category: 'Security Headers',
      status: 'missing',
      weight: 18,
      earned: 0,
      observed: 'Header not present',
      summary:
        'Missing CSP removes an important browser defense against cross-site scripting (XSS) and unauthorized script injection.',
      recommendation:
        'Add a Content-Security-Policy starting in Report-Only mode to allow only trusted script, style, and API origins.',
      snippets: makeSnippetMap(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';",
        `app.use(helmet.contentSecurityPolicy({\n  directives: {\n    defaultSrc: ["'self'"],\n    frameAncestors: ["'none'"],\n  },\n}));`,
      ),
    });
  } else {
    const hasUnsafeEval = /'unsafe-eval'/i.test(csp);
    const hasUnsafeInlineScript =
      /script-src[^;]*'unsafe-inline'/i.test(csp) ||
      (!/script-src/i.test(csp) && /default-src[^;]*'unsafe-inline'/i.test(csp));
    const hasWildcardScript = /script-src[^;]*\s\*(?:\s|;|$)/i.test(csp);
    const weaknesses: string[] = [];
    if (hasUnsafeEval) weaknesses.push("'unsafe-eval'");
    if (hasUnsafeInlineScript) weaknesses.push("'unsafe-inline' in script-src");
    if (hasWildcardScript) weaknesses.push('wildcard (*) script origin');

    checks.push({
      id: 'csp',
      title: 'Content Security Policy (CSP)',
      headerKey: 'Content-Security-Policy',
      category: 'Security Headers',
      status: weaknesses.length === 0 ? 'pass' : 'warn',
      weight: 18,
      earned: weaknesses.length === 0 ? 18 : 11,
      observed: csp.length > 140 ? `${csp.slice(0, 140)}…` : csp,
      summary:
        weaknesses.length === 0
          ? 'CSP restricts loaded scripts and resources without dangerous inline/eval exceptions.'
          : `CSP is active, but permits ${weaknesses.join(', ')}, weakening protection against injected scripts.`,
      recommendation:
        'Tighten script-src with nonces or hashes and avoid unsafe-eval or broad wildcard sources.',
      snippets: makeSnippetMap(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';",
        `app.use(helmet.contentSecurityPolicy({\n  directives: {\n    defaultSrc: ["'self'"],\n    scriptSrc: ["'self'"],\n    objectSrc: ["'none'"],\n    frameAncestors: ["'none'"],\n  },\n}));`,
      ),
    });
  }

  // 5. X-Frame-Options / frame-ancestors
  const xfo = headers['x-frame-options'];
  const cspHasFrameAncestors = Boolean(csp && /frame-ancestors\s+/i.test(csp));
  const frameProtected =
    cspHasFrameAncestors || (xfo ? /^(deny|sameorigin)$/i.test(xfo.trim()) : false);
  checks.push({
    id: 'clickjacking',
    title: 'Clickjacking Protection',
    headerKey: 'X-Frame-Options',
    category: 'Security Headers',
    status: frameProtected ? 'pass' : 'missing',
    weight: 8,
    earned: frameProtected ? 8 : 0,
    observed: xfo
      ? `X-Frame-Options: ${xfo}`
      : cspHasFrameAncestors
        ? 'Protected via CSP frame-ancestors directive'
        : 'Header not present',
    summary: frameProtected
      ? 'Prevents attackers from embedding your site inside a hidden iframe to trick visitors.'
      : 'Pages could be framed by malicious websites for clickjacking attacks.',
    recommendation: 'Add X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.',
    snippets: makeSnippetMap(
      'X-Frame-Options',
      'DENY',
      `app.use(helmet.frameguard({ action: 'deny' }));`,
    ),
  });

  // 6. X-Content-Type-Options
  const xcto = headers['x-content-type-options'];
  const hasNosniff = Boolean(xcto && xcto.toLowerCase().includes('nosniff'));
  checks.push({
    id: 'xcto',
    title: 'MIME Sniffing Protection',
    headerKey: 'X-Content-Type-Options',
    category: 'Security Headers',
    status: hasNosniff ? 'pass' : 'missing',
    weight: 7,
    earned: hasNosniff ? 7 : 0,
    observed: xcto ?? 'Header not present',
    summary: hasNosniff
      ? 'Browsers must honor declared Content-Type headers instead of guessing executable formats.'
      : 'Without nosniff, browsers may misinterpret uploaded images or text as executable scripts.',
    recommendation: 'Always send X-Content-Type-Options: nosniff on every response.',
    snippets: makeSnippetMap(
      'X-Content-Type-Options',
      'nosniff',
      `app.use(helmet.noSniff());`,
    ),
  });

  // 7. Referrer-Policy
  const rp = headers['referrer-policy'];
  const safeReferrerPolicies = [
    'no-referrer',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin',
    'no-referrer-when-downgrade',
  ];
  const rpValid = Boolean(
    rp &&
      safeReferrerPolicies.some((p) =>
        rp
          .toLowerCase()
          .split(',')
          .map((x) => x.trim())
          .includes(p),
      ),
  );
  checks.push({
    id: 'referrer-policy',
    title: 'Referrer Policy',
    headerKey: 'Referrer-Policy',
    category: 'Security Headers',
    status: !rp ? 'missing' : rpValid ? 'pass' : 'warn',
    weight: 6,
    earned: !rp ? 0 : rpValid ? 6 : 3,
    observed: rp ?? 'Header not present',
    summary: !rp
      ? 'Full URLs (possibly containing tokens or user IDs) may leak to third-party links.'
      : rpValid
        ? 'Limits how much URL path information is shared with external sites.'
        : 'Referrer-Policy value may leak sensitive URL parameters to other origins.',
    recommendation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
    snippets: makeSnippetMap(
      'Referrer-Policy',
      'strict-origin-when-cross-origin',
      `app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));`,
    ),
  });

  // 8. Permissions-Policy
  const pp = headers['permissions-policy'] ?? headers['feature-policy'];
  checks.push({
    id: 'permissions-policy',
    title: 'Permissions Policy',
    headerKey: 'Permissions-Policy',
    category: 'Security Headers',
    status: pp ? 'pass' : 'missing',
    weight: 6,
    earned: pp ? 6 : 0,
    observed: pp ? (pp.length > 100 ? `${pp.slice(0, 100)}…` : pp) : 'Header not present',
    summary: pp
      ? 'Restricts powerful browser APIs like camera, microphone, and geolocation.'
      : 'Unused browser APIs remain enabled by default if third-party scripts run on the page.',
    recommendation: 'Disable unused features such as camera, microphone, and geolocation.',
    snippets: makeSnippetMap(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=()',
    ),
  });

  // 9. Cross-Origin-Opener-Policy (COOP)
  const coop = headers['cross-origin-opener-policy'];
  const goodCoop = Boolean(coop && /same-origin/i.test(coop));
  checks.push({
    id: 'coop',
    title: 'Cross-Origin Opener Policy (COOP)',
    headerKey: 'Cross-Origin-Opener-Policy',
    category: 'Security Headers',
    status: goodCoop ? 'pass' : coop ? 'warn' : 'info',
    weight: 4,
    earned: goodCoop ? 4 : coop ? 2 : 0,
    observed: coop ?? 'Header not present',
    summary: goodCoop
      ? 'Isolates your browsing context from cross-origin popups and tab-nabbing vectors.'
      : 'Adding COOP isolates your window from other origins (test carefully if using popup OAuth).',
    recommendation: 'Consider Cross-Origin-Opener-Policy: same-origin-allow-popups or same-origin.',
    snippets: makeSnippetMap(
      'Cross-Origin-Opener-Policy',
      'same-origin-allow-popups',
      `app.use(helmet.crossOriginOpenerPolicy({ policy: 'same-origin-allow-popups' }));`,
    ),
  });

  // 10. Server / Technology disclosure
  const server = headers['server'];
  const poweredBy = headers['x-powered-by'] ?? headers['x-aspnet-version'];
  const serverLeaksVersion = Boolean(server && /\d+\.\d+/.test(server));
  const leaksAny = Boolean(poweredBy || serverLeaksVersion);
  checks.push({
    id: 'server-disclosure',
    title: 'Server Version Disclosure',
    headerKey: 'Server / X-Powered-By',
    category: 'Exposure & Leakage',
    status: leaksAny ? 'warn' : 'pass',
    weight: 4,
    earned: leaksAny ? 1 : 4,
    observed:
      [
        server ? `Server: ${server}` : null,
        headers['x-powered-by'] ? `X-Powered-By: ${headers['x-powered-by']}` : null,
        headers['x-aspnet-version'] ? `X-AspNet-Version: ${headers['x-aspnet-version']}` : null,
      ]
        .filter(Boolean)
        .join(' · ') || 'No version headers disclosed',
    summary: leaksAny
      ? 'Exposing exact software versions helps automated bots target known outdated releases.'
      : 'Server headers do not expose specific framework or patch version numbers.',
    recommendation: 'Suppress X-Powered-By and hide software version strings from Server headers.',
    snippets: {
      nginx: `server_tokens off;`,
      apache: `ServerTokens Prod\nServerSignature Off`,
      express: `app.disable('x-powered-by');`,
      cloudflare: 'Use Transform Rules to remove X-Powered-By response headers.',
    },
  });

  // 11. Cookies
  const cookieEval = analyzeCookies(setCookies);
  checks.push({
    id: 'cookie-flags',
    title: 'Cookie Security Attributes',
    headerKey: 'Set-Cookie',
    category: 'Cookies & Sessions',
    status: cookieEval.status,
    weight: cookieEval.weight,
    earned: cookieEval.earned,
    observed: cookieEval.observed,
    summary: cookieEval.summary,
    recommendation: cookieEval.recommendation,
    snippets: {
      express: `res.cookie('session', token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: 'lax',\n});`,
      nginx: `proxy_cookie_flags ~ secure httponly samesite=lax;`,
      apache: `Header edit Set-Cookie ^(.*)$ "$1; HttpOnly; Secure; SameSite=Lax"`,
    },
  });

  // 12. DNS Email Protection (optional when DNS checked)
  if (input.dns?.checked) {
    const hasSpf = Boolean(input.dns.spfRecord);
    const hasDmarc = Boolean(input.dns.dmarcRecord);
    const emailStatus: CheckStatus =
      hasSpf && hasDmarc ? 'pass' : hasSpf || hasDmarc ? 'warn' : 'info';
    checks.push({
      id: 'dns-email',
      title: 'Email Spoofing Protection (SPF / DMARC)',
      category: 'DNS & Email',
      status: emailStatus,
      weight: 6,
      earned: hasSpf && hasDmarc ? 6 : hasSpf || hasDmarc ? 3 : 0,
      observed: [
        hasSpf ? `SPF: ${input.dns.spfRecord}` : 'SPF: missing',
        hasDmarc ? `DMARC: ${input.dns.dmarcRecord}` : 'DMARC: missing',
      ].join(' · '),
      summary:
        hasSpf && hasDmarc
          ? 'Both SPF and DMARC DNS records are configured to deter domain spoofing.'
          : 'Missing SPF or DMARC allows attackers to spoof emails appearing to come from your domain.',
      recommendation:
        'Publish a TXT SPF record on the root domain and a _dmarc TXT policy (starting with p=none or p=quarantine).',
      snippets: {
        cloudflare: `TXT  @       "v=spf1 -all"  (or include your email provider)\nTXT  _dmarc  "v=DMARC1; p=quarantine; rua=mailto:dmarc@${hostname}"`,
      },
    });
  }

  // Normalize score to 0..100 strictly from earned/weight of included checks
  const totalWeight = checks.reduce((sum, c) => sum + c.weight, 0);
  const totalEarned = checks.reduce((sum, c) => sum + c.earned, 0);
  const score = totalWeight > 0 ? Math.round((totalEarned / totalWeight) * 100) : 0;

  const counts = checks.reduce(
    (acc, c) => {
      acc[c.status] += 1;
      return acc;
    },
    { pass: 0, warn: 0, missing: 0, info: 0 },
  );

  return {
    id: `rpt_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    targetUrl: input.targetUrl,
    hostname,
    finalUrl,
    source: input.source,
    checkedAt: input.checkedAt ?? new Date().toISOString(),
    statusCode: input.statusCode,
    redirectChain: input.redirectChain ?? [],
    redirectsHttpToHttps: input.redirectsHttpToHttps,
    score,
    grade: computeGrade(score),
    counts,
    tls: input.tls,
    dns: input.dns,
    rawHeaders: headers,
    setCookies,
    checks,
  };
}

export function groupChecksByCategory(
  checks: SecurityCheckItem[],
): Array<{ category: CheckCategory; items: SecurityCheckItem[] }> {
  const order: CheckCategory[] = [
    'Transport & TLS',
    'Security Headers',
    'Cookies & Sessions',
    'Exposure & Leakage',
    'DNS & Email',
  ];
  return order
    .map((category) => ({
      category,
      items: checks.filter((c) => c.category === category),
    }))
    .filter((group) => group.items.length > 0);
}
