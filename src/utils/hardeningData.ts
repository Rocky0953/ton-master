import type { ChecklistItem, ConfigPlatform } from '../types/security';

export const HARDENING_CHECKLIST: ChecklistItem[] = [
  {
    id: 'auth-mfa',
    category: 'Accounts & Access',
    title: 'Admin login uses strong password hashing & MFA',
    description:
      'Protect admin panels and hosting dashboards (Cloudflare, registrar, cPanel, GitHub) with 2FA and bcrypt/Argon2 password hashes.',
    priority: 'Essential',
  },
  {
    id: 'env-secrets',
    category: 'Accounts & Access',
    title: 'API keys and database credentials are not in frontend code',
    description:
      'Keep private keys, database passwords, and bot tokens inside server environment variables (.env) — never commit .env to GitHub.',
    priority: 'Essential',
  },
  {
    id: 'rate-limit',
    category: 'Accounts & Access',
    title: 'Rate limiting on login, OTP, and public API routes',
    description:
      'Throttle repeated requests per IP/account to stop credential stuffing, OTP spam, and automated abuse.',
    priority: 'High',
  },
  {
    id: 'sql-injection',
    category: 'Backend & Data',
    title: 'All database queries use parameterized statements',
    description:
      'Never concatenate user input directly into SQL/NoSQL queries. Validate field types and lengths on the server.',
    priority: 'Essential',
  },
  {
    id: 'xss-escaping',
    category: 'Backend & Data',
    title: 'User input is escaped before rendering in HTML',
    description:
      'Avoid innerHTML or raw HTML injection with user-submitted text. Sanitize rich text if absolutely required.',
    priority: 'Essential',
  },
  {
    id: 'access-control',
    category: 'Backend & Data',
    title: 'Server verifies ownership on every private data request',
    description:
      'Do not trust user IDs or prices sent from the browser. Verify session identity and role permissions on the backend.',
    priority: 'Essential',
  },
  {
    id: 'file-uploads',
    category: 'Backend & Data',
    title: 'File uploads restrict type, size, and storage location',
    description:
      'Verify file MIME/content, enforce size limits, generate random filenames, and never execute uploaded files.',
    priority: 'High',
  },
  {
    id: 'waf-ddos',
    category: 'Infrastructure & Edge',
    title: 'WAF / DDoS protection enabled (e.g., Cloudflare proxy)',
    description:
      'Front the origin server with a proxy CDN and firewall rules to absorb traffic spikes and block common bot traffic.',
    priority: 'High',
  },
  {
    id: 'dependency-updates',
    category: 'Infrastructure & Edge',
    title: 'Packages and server OS receive regular security updates',
    description:
      'Enable GitHub Dependabot alerts and run npm audit / OS patches regularly to close known library flaws.',
    priority: 'High',
  },
  {
    id: 'backups',
    category: 'Infrastructure & Edge',
    title: 'Automated encrypted backups tested for restore',
    description:
      'Keep daily off-site backups of databases and uploads so recovery is fast if anything breaks or gets corrupted.',
    priority: 'Essential',
  },
  {
    id: 'hide-debug',
    category: 'Infrastructure & Edge',
    title: 'Production disables debug logs, stack traces, and .git access',
    description:
      'Ensure /.env, /.git/, and database admin ports (3306, 5432, 27017) are never publicly reachable from the internet.',
    priority: 'Essential',
  },
  {
    id: 'security-txt',
    category: 'Monitoring',
    title: 'Error monitoring and /.well-known/security.txt configured',
    description:
      'Log failed logins and 5xx spikes with alerts, and publish a responsible disclosure email in security.txt.',
    priority: 'Recommended',
  },
];

export const PLATFORM_FULL_CONFIGS: Record<
  ConfigPlatform,
  { label: string; filename: string; description: string; code: string }
> = {
  nginx: {
    label: 'Nginx',
    filename: '/etc/nginx/snippets/security-headers.conf',
    description: 'Include inside your HTTPS server { ... } block and reload Nginx.',
    code: `# Hide exact Nginx version
server_tokens off;

# Enforce HTTPS for 1 year (+ subdomains)
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

# Restrict scripts & framing (adjust domains as needed)
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';" always;

# Legacy framing, MIME, referrer & browser feature controls
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
add_header Cross-Origin-Opener-Policy "same-origin-allow-popups" always;`,
  },
  apache: {
    label: 'Apache',
    filename: '.htaccess or VirtualHost config',
    description: 'Requires mod_headers enabled (a2enmod headers).',
    code: `ServerTokens Prod
ServerSignature Off

<IfModule mod_headers.c>
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
  Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';"
  Header always set X-Frame-Options "DENY"
  Header always set X-Content-Type-Options "nosniff"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
  Header always set Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()"
  Header always set Cross-Origin-Opener-Policy "same-origin-allow-popups"
  Header unset X-Powered-By
</IfModule>`,
  },
  express: {
    label: 'Express / Node',
    filename: 'server.ts (using helmet)',
    description: 'Install helmet (npm install helmet) and mount before your routes.',
    code: `import express from 'express';
import helmet from 'helmet';

const app = express();
app.disable('x-powered-by');

app.use(
  helmet({
    hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
    frameguard: { action: 'deny' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'https:'],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
  }),
);`,
  },
  cloudflare: {
    label: 'Cloudflare / Netlify',
    filename: 'public/_headers',
    description: 'Place in your static build output folder for Cloudflare Pages or Netlify.',
    code: `/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
  Cross-Origin-Opener-Policy: same-origin-allow-popups`,
  },
};

export const SAMPLE_PASTE_HEADERS = `HTTP/2 200 OK
server: nginx/1.18.0
content-type: text/html; charset=utf-8
x-powered-by: Express
cache-control: public, max-age=3600
set-cookie: sid=example_token; Path=/; HttpOnly`;

export const SAMPLE_STRONG_HEADERS = `HTTP/2 200 OK
strict-transport-security: max-age=31536000; includeSubDomains; preload
content-security-policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self';
x-frame-options: DENY
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=(), payment=()
cross-origin-opener-policy: same-origin
set-cookie: session=example; Path=/; Secure; HttpOnly; SameSite=Lax`;
