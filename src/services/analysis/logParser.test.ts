import { describe, expect, it } from 'vitest';
import { parseApacheLog } from './logParser';
import { analyzeLog, getSuccessfulLoginLine } from './logRules';

function line(second: number, status = 401, ip = '198.51.100.24', path = '/login') {
  const minute = Math.floor(second / 60);
  const remainingSecond = second % 60;
  return `${ip} - - [01/Jan/2026:00:${String(minute).padStart(2, '0')}:${String(remainingSecond).padStart(2, '0')} +0000] "POST ${path} HTTP/1.1" ${status} 123 "-" "test-agent"`;
}

describe('Apache log parsing', () => {
  it('parses Combined-format requests and retains physical line numbers', () => {
    const parsed = parseApacheLog(`${line(0, 200)}\nnot an apache line\n\n${line(1, 404).replace('POST', 'M-SEARCH')}`);
    expect(parsed.entries).toHaveLength(2);
    expect(parsed.entries.map((entry) => entry.lineNumber)).toEqual([1, 4]);
    expect(parsed.entries[0]).toMatchObject({ ip: '198.51.100.24', method: 'POST', path: '/login', status: 200 });
    expect(parsed.entries[1].method).toBe('M-SEARCH');
    expect(parsed.entries[0].timestamp.toISOString()).toBe('2026-01-01T00:00:00.000Z');
    expect(parsed.malformedLines).toBe(1);
    expect(parsed.malformedLineNumbers).toEqual([2]);
  });

  it('parses Common-format requests without referrer or user-agent', () => {
    const parsed = parseApacheLog(
      '10.0.0.1 - bob [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.0" 304 -',
    );
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.malformedLines).toBe(0);
    expect(parsed.entries[0]).toMatchObject({ ip: '10.0.0.1', method: 'GET', path: '/', status: 304 });
  });

  it('normalizes timestamps with a timezone offset to UTC', () => {
    const parsed = parseApacheLog(
      '10.0.0.1 - bob [01/Jan/2026:03:00:00 +0300] "GET / HTTP/1.0" 200 -',
    );
    expect(parsed.entries[0]?.timestamp.toISOString()).toBe('2026-01-01T00:00:00.000Z');
  });

  it('handles empty logs and rejects malformed or impossible timestamps', () => {
    expect(parseApacheLog(' \n\n').entries).toEqual([]);
    expect(parseApacheLog(' \n\n').malformedLines).toBe(0);
    const parsed = parseApacheLog(`${line(0).replace('01/Jan/2026:00:00:00', '31/Feb/2026:25:61:61')}\nmalformed`);
    expect(parsed.entries).toHaveLength(0);
    expect(parsed.malformedLines).toBe(2);
    expect(parsed.malformedLineNumbers).toEqual([1, 2]);
  });
});

describe('Apache log detection rules', () => {
  it('does not flag a clean Apache log', () => {
    const clean = [200, 200, 304, 200].map((status, index) =>
      line(index, status, '198.51.100.9', '/home'),
    ).join('\n');
    expect(analyzeLog(clean, 'ev-clean')).toEqual([]);
  });

  it('flags five failed login attempts in an inclusive 60-second window', () => {
    const findings = analyzeLog([0, 15, 30, 45, 60].map((second) => line(second)).join('\n'), 'ev-1');
    const login = findings.find((finding) => finding.ruleId === 'LOG-001');
    expect(login).toMatchObject({
      evidence: { count: 5, sourceIp: '198.51.100.24', lineNumbers: [1, 2, 3, 4, 5] },
      severity: 'high',
    });
  });

  it('only treats complete login path segments as authentication paths', () => {
    for (const path of ['/author', '/oauth/callback', '/dashboard?next=/login', '/admin/login']) {
      const requests = [0, 1, 2, 3, 4].map((second) =>
        line(second, 401, '198.51.100.24', path),
      ).join('\n');
      expect(analyzeLog(requests, `ev-auth-${path}`).some((finding) => finding.ruleId === 'LOG-001')).toBe(false);
    }

    const apiAuth = [0, 10, 20, 30, 40].map((second) =>
      line(second, 401, '198.51.100.24', '/api/auth/session'),
    ).join('\n');
    expect(analyzeLog(apiAuth, 'ev-api-auth').some((finding) => finding.ruleId === 'LOG-001')).toBe(true);
  });

  it('does not flag fewer than five failures or attempts outside the window', () => {
    expect(analyzeLog([0, 10, 20, 30].map((second) => line(second)).join('\n'), 'ev-1')
      .some((finding) => finding.ruleId === 'LOG-001')).toBe(false);
    expect(analyzeLog([0, 16, 32, 48, 64].map((second) => line(second)).join('\n'), 'ev-1')
      .some((finding) => finding.ruleId === 'LOG-001')).toBe(false);
  });

  it('counts failed login attempts independently for each source IP', () => {
    const requests = Array.from({ length: 5 }, (_, ipIndex) =>
      Array.from({ length: 4 }, (_, attempt) =>
        line(attempt * 10, 401, `192.0.2.${ipIndex + 1}`, '/login'),
      ),
    ).flat().join('\n');
    expect(analyzeLog(requests, 'ev-login-multiple-ips')
      .some((finding) => finding.ruleId === 'LOG-001')).toBe(false);
  });

  it('groups sensitive path requests by IP and path, ignoring the query string', () => {
    const paths = ['/.env', '/.env?download=1', '/.env?next=/admin', '/.env', '/.env'];
    const requests = paths.map((path, index) =>
      line(index, 404, '203.0.113.7', path),
    ).join('\n');
    const sensitive = analyzeLog(requests, 'ev-sensitive').filter((finding) => finding.ruleId === 'LOG-002');
    expect(sensitive).toHaveLength(1);
    expect(sensitive[0]).toMatchObject({
      title: 'طلب إلى مسار حساس: /.env',
      severity: 'medium',
      evidence: { count: 5, sourceIp: '203.0.113.7', lineNumbers: [1, 2, 3, 4, 5] },
    });
  });

  it('recognizes configured sensitive files and directory prefixes only', () => {
    const sensitivePaths = [
      '/.env.local', '/.git/config', '/admin/users', '/administrator',
      '/wp-admin/index.php', '/phpmyadmin', '/backup.zip', '/database.sql', '/old.bak',
    ];
    const expected = sensitivePaths.map((path, index) => line(index, 404, '203.0.113.8', path)).join('\n');
    const findings = analyzeLog(expected, 'ev-paths').filter((finding) => finding.ruleId === 'LOG-002');
    expect(findings.map((finding) => finding.title.replace('طلب إلى مسار حساس: ', ''))).toEqual(sensitivePaths);

    const partials = ['/administrator2', '/administer', '/backup.zip.old', '/readme.txt?next=/.env'];
    const ignored = partials.map((path, index) => line(index, 404, '203.0.113.8', path)).join('\n');
    expect(analyzeLog(ignored, 'ev-not-paths').some((finding) => finding.ruleId === 'LOG-002')).toBe(false);
  });

  it('raises a sensitive path group to high when any request returned 200', () => {
    const requests = [
      line(0, 404, '203.0.113.8', '/.env'),
      line(1, 200, '203.0.113.8', '/.env?source=check'),
      line(2, 404, '203.0.113.8', '/.env'),
    ].join('\n');
    const finding = analyzeLog(requests, 'ev-sensitive-200').find((item) => item.ruleId === 'LOG-002');
    expect(finding).toMatchObject({
      severity: 'high',
      evidence: { count: 3, sourceIp: '203.0.113.8', lineNumbers: [1, 2, 3] },
    });
    expect(finding?.interpretation).toContain('200 في السطر 2');
  });

  it('keeps dashboard responses at medium and notes a 200 may be legitimate admin access', () => {
    const paths = ['/admin', '/admin/users', '/administrator', '/wp-admin', '/phpmyadmin'];
    const requests = paths.map((path, index) => line(index, 200, '203.0.113.16', path)).join('\n');
    const findings = analyzeLog(requests, 'ev-admin-200').filter((finding) => finding.ruleId === 'LOG-002');
    expect(findings).toHaveLength(paths.length);
    expect(findings.every((finding) => finding.severity === 'medium')).toBe(true);
    expect(findings.every((finding) => finding.interpretation.includes('قد يكون ذلك دخول مدير شرعي'))).toBe(true);
  });

  it('keeps successful responses to sensitive files at high severity', () => {
    const paths = ['/.env', '/.env.local', '/.git', '/.git/config', '/backup.zip', '/export.sql', '/archive.bak'];
    const requests = paths.map((path, index) => line(index, 200, '203.0.113.17', path)).join('\n');
    const findings = analyzeLog(requests, 'ev-sensitive-files-200').filter((finding) => finding.ruleId === 'LOG-002');
    expect(findings).toHaveLength(paths.length);
    expect(findings.every((finding) => finding.severity === 'high')).toBe(true);
  });

  it('reports the observed error-rate numerator and denominator', () => {
    const requests = [
      ...Array.from({ length: 5 }, (_, index) => line(index, 404, '203.0.113.7', '/.env')),
      ...Array.from({ length: 5 }, (_, index) => line(index + 5, 200, '203.0.113.7', '/home')),
    ].join('\n');
    const findings = analyzeLog(requests, 'ev-2');
    expect(findings.find((finding) => finding.ruleId === 'LOG-003')).toMatchObject({
      evidence: { count: 5, sourceIp: '203.0.113.7' },
      interpretation: expect.stringContaining('5 من أصل 10'),
    });
  });

  it('does not treat a sub-50% error ratio as a high error rate', () => {
    const requests = [
      ...Array.from({ length: 5 }, (_, index) => line(index, 404, '203.0.113.7', '/home')),
      ...Array.from({ length: 6 }, (_, index) => line(index + 5, 200, '203.0.113.7', '/home')),
    ].join('\n');
    expect(analyzeLog(requests, 'ev-2').some((finding) => finding.ruleId === 'LOG-003')).toBe(false);
  });

  it('does not count 5xx responses in the error-rate numerator', () => {
    const statuses = [501, 504, 500, 502, 503, 200, 200, 200, 200, 200];
    const requests = statuses.map((status, index) => line(index, status, '203.0.113.9', '/status')).join('\n');
    expect(analyzeLog(requests, 'ev-3').some((finding) => finding.ruleId === 'LOG-003')).toBe(false);
  });

  it('does not flag four 404 responses even when all requests are errors', () => {
    const requests = Array.from({ length: 4 }, (_, index) =>
      line(index * 10, 404, '203.0.113.20', '/missing'),
    ).join('\n');
    expect(analyzeLog(requests, 'ev-four-404')
      .some((finding) => finding.ruleId === 'LOG-003')).toBe(false);
  });

  it('does not flag a successful-login chain after only two failed attempts', () => {
    const requests = [
      line(0, 401, '203.0.113.21', '/login'),
      line(30, 401, '203.0.113.21', '/login'),
      line(60, 302, '203.0.113.21', '/login'),
      line(70, 200, '203.0.113.21', '/home'),
    ].join('\n');
    expect(analyzeLog(requests, 'ev-login-two-failures')
      .some((finding) => finding.ruleId === 'LOG-004')).toBe(false);
  });

  it('flags a successful login when the login response is 200', () => {
    const requests = [
      line(0, 401, '203.0.113.22', '/login'),
      line(20, 401, '203.0.113.22', '/login'),
      line(40, 401, '203.0.113.22', '/login'),
      line(60, 200, '203.0.113.22', '/login'),
      line(70, 200, '203.0.113.22', '/home'),
    ].join('\n');
    expect(analyzeLog(requests, 'ev-login-200')
      .some((finding) => finding.ruleId === 'LOG-004')).toBe(true);
  });

  it('flags a successful login after at least three recent failed attempts and a later 2xx request', () => {
    const requests = [
      line(0, 401, '203.0.113.10', '/login'),
      line(30, 403, '203.0.113.10', '/api/login'),
      line(60, 401, '203.0.113.10', '/signin'),
      line(90, 302, '203.0.113.10', '/auth'),
      line(100, 200, '203.0.113.10', '/dashboard'),
    ].join('\n');
    const finding = analyzeLog(requests, 'ev-login-chain').find((item) => item.ruleId === 'LOG-004');
    expect(finding).toMatchObject({
      severity: 'high',
      evidence: {
        sourceIp: '203.0.113.10',
        count: 3,
        timeframe: '10 دقائق',
        lineNumbers: [1, 2, 3, 4, 5],
      },
    });
    expect(finding?.interpretation).toContain('سطر الدخول الناجح 4');
    expect(finding && getSuccessfulLoginLine({
      ...finding,
      interpretation: 'تغيرت صياغة التفسير بالكامل.',
    })).toBe(4);
  });

  it('does not flag the login chain without a later successful non-login request', () => {
    const requests = [
      line(0, 401, '203.0.113.11', '/login'),
      line(30, 403, '203.0.113.11', '/login'),
      line(60, 401, '203.0.113.11', '/login'),
      line(90, 302, '203.0.113.11', '/login'),
      line(100, 404, '203.0.113.11', '/dashboard'),
    ].join('\n');
    expect(analyzeLog(requests, 'ev-login-no-follow-up').some((finding) => finding.ruleId === 'LOG-004')).toBe(false);
  });

  it('does not join failed logins to a successful login outside the ten-minute window', () => {
    const requests = [
      line(0, 401, '203.0.113.15', '/login'),
      line(30, 403, '203.0.113.15', '/login'),
      line(60, 401, '203.0.113.15', '/login'),
      line(661, 302, '203.0.113.15', '/login'),
      line(662, 200, '203.0.113.15', '/dashboard'),
    ].join('\n');
    expect(analyzeLog(requests, 'ev-login-expired').some((finding) => finding.ruleId === 'LOG-004')).toBe(false);
  });

  it('groups decoded SQLi, path traversal, and XSS patterns by IP and attack type', () => {
    const samples = [
      '/?q=%27%20OR%201%3D1',
      '/?q=%27%20OR%20%271%27%3D%271',
      '/?q=UNION%20SELECT%20password',
      '/?q=sleep%2810%29',
      '/%2e%2e%2fsecret',
      '/..%5csecret',
      '/etc/passwd',
      '/?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E',
      '/?q=javascript%3Aalert%281%29',
      '/?q=%3Cimg%20onerror%3Dalert%281%29%3E',
    ];
    const requests = samples.map((path, index) => line(index, 200, '203.0.113.12', path)).join('\n');
    const findings = analyzeLog(requests, 'ev-injection').filter((finding) => finding.ruleId === 'LOG-005');
    expect(findings).toHaveLength(3);
    expect(findings.map((finding) => finding.interpretation)).toEqual(expect.arrayContaining([
      expect.stringContaining('SQLi'),
      expect.stringContaining('Path traversal'),
      expect.stringContaining('XSS'),
    ]));
    expect(findings.map((finding) => finding.evidence.count)).toEqual([4, 3, 3]);
    expect(findings.every((finding) => finding.severity === 'medium'
      && finding.evidence.sourceIp === '203.0.113.12')).toBe(true);
  });

  it('does not flag ordinary names or harmless uses of select as injection', () => {
    const requests = [
      line(0, 200, '203.0.113.13', '/search?q=O%27Brien'),
      line(1, 200, '203.0.113.13', '/search?field=select'),
      line(2, 200, '203.0.113.13', '/search?q=%ZZ'),
    ].join('\n');
    expect(analyzeLog(requests, 'ev-benign').some((finding) => finding.ruleId === 'LOG-005')).toBe(false);
  });

  it('uses unique IDs when a request matches multiple attack types', () => {
    const request = line(
      0,
      200,
      '203.0.113.14',
      '/?q=%27%20OR%201%3D1%20%3Cscript%3E%20..%2Fsecret',
    );
    const findings = analyzeLog(request, 'ev-unique').filter((finding) => finding.ruleId === 'LOG-005');
    expect(findings).toHaveLength(3);
    expect(new Set(findings.map((finding) => finding.id)).size).toBe(3);
  });

  it('returns no findings for empty or wholly malformed input', () => {
    expect(analyzeLog('', 'ev-1')).toEqual([]);
    expect(analyzeLog('not a log\nalso not a log', 'ev-1')).toEqual([]);
  });
});
