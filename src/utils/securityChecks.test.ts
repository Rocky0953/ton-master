import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeGrade,
  evaluateSecurityReport,
  isBlockedIpAddress,
  normalizeTargetUrl,
  parseRawHeaders,
} from './securityChecks';

test('normalizeTargetUrl adds https scheme and rejects invalid inputs', () => {
  const ok1 = normalizeTargetUrl('tonmaster.online');
  assert.equal(ok1.ok, true);
  if (ok1.ok) {
    assert.equal(ok1.normalized, 'https://tonmaster.online/');
    assert.equal(ok1.hostname, 'tonmaster.online');
  }

  const badScheme = normalizeTargetUrl('javascript:alert(1)');
  assert.equal(badScheme.ok, false);

  const localHost = normalizeTargetUrl('http://localhost:3000');
  assert.equal(localHost.ok, false);

  const blank = normalizeTargetUrl('   ');
  assert.equal(blank.ok, false);
});

test('isBlockedIpAddress blocks private, loopback, metadata, and link-local addresses', () => {
  assert.equal(isBlockedIpAddress('127.0.0.1'), true);
  assert.equal(isBlockedIpAddress('10.0.0.5'), true);
  assert.equal(isBlockedIpAddress('172.16.1.1'), true);
  assert.equal(isBlockedIpAddress('192.168.1.10'), true);
  assert.equal(isBlockedIpAddress('169.254.169.254'), true);
  assert.equal(isBlockedIpAddress('100.64.0.1'), true);
  assert.equal(isBlockedIpAddress('0.0.0.0'), true);
  assert.equal(isBlockedIpAddress('::1'), true);
  assert.equal(isBlockedIpAddress('::ffff:127.0.0.1'), true);
  assert.equal(isBlockedIpAddress('fe80::1'), true);
  assert.equal(isBlockedIpAddress('fc00::1'), true);

  // Public routable IPs are allowed
  assert.equal(isBlockedIpAddress('93.184.216.34'), false);
  assert.equal(isBlockedIpAddress('1.1.1.1'), false);
  assert.equal(isBlockedIpAddress('2606:2800:220:1:248:1893:25c8:1946'), false);
});

test('parseRawHeaders extracts HTTP status, lowercase keys, and multiple Set-Cookie headers', () => {
  const raw = [
    'HTTP/2 200 OK',
    'Strict-Transport-Security: max-age=31536000; includeSubDomains',
    'X-Content-Type-Options: nosniff',
    'Set-Cookie: a=1; Secure; HttpOnly; SameSite=Lax',
    'Set-Cookie: b=2; Path=/',
  ].join('\n');

  const parsed = parseRawHeaders(raw);
  assert.equal(parsed.statusCode, 200);
  assert.equal(parsed.headers['x-content-type-options'], 'nosniff');
  assert.equal(parsed.setCookies.length, 2);
});

test('evaluateSecurityReport scores a hardened HTTPS site as A+', () => {
  const report = evaluateSecurityReport({
    targetUrl: 'https://example.com',
    finalUrl: 'https://example.com/',
    source: 'pasted',
    redirectsHttpToHttps: true,
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'content-security-policy':
        "default-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self';",
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(), microphone=()',
      'cross-origin-opener-policy': 'same-origin',
    },
    setCookies: ['session=abc; Path=/; Secure; HttpOnly; SameSite=Lax'],
    tls: {
      available: true,
      authorized: true,
      protocol: 'TLSv1.3',
      issuer: "Let's Encrypt",
      daysRemaining: 65,
    },
    dns: {
      checked: true,
      spfRecord: 'v=spf1 -all',
      dmarcRecord: 'v=DMARC1; p=reject',
    },
  });

  assert.equal(report.grade, 'A+');
  assert.equal(report.counts.missing, 0);
  assert.equal(report.score >= 95, true);
});

test('evaluateSecurityReport flags missing headers and insecure cookies on bare HTTP site', () => {
  const report = evaluateSecurityReport({
    targetUrl: 'http://example.com',
    finalUrl: 'http://example.com/',
    source: 'pasted',
    headers: {
      server: 'nginx/1.18.0',
      'x-powered-by': 'Express',
    },
    setCookies: ['sid=123; Path=/'],
  });

  assert.equal(report.grade, 'F');
  assert.equal(report.counts.missing >= 5, true);
  assert.equal(report.checks.find((c) => c.id === 'server-disclosure')?.status, 'warn');
  assert.equal(report.checks.find((c) => c.id === 'cookie-flags')?.status, 'missing');
});

test('computeGrade maps score boundaries accurately', () => {
  assert.equal(computeGrade(98), 'A+');
  assert.equal(computeGrade(85), 'A');
  assert.equal(computeGrade(72), 'B');
  assert.equal(computeGrade(58), 'C');
  assert.equal(computeGrade(44), 'D');
  assert.equal(computeGrade(20), 'F');
});
