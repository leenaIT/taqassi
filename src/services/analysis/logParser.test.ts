import { describe, expect, it } from 'vitest';
import { parseApacheLog } from './logParser';
import { analyzeLog } from './logRules';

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
    expect(login).toMatchObject({ evidence: { count: 5, lineNumbers: [1, 2, 3, 4, 5] }, severity: 'high' });
  });

  it('does not flag fewer than five failures or attempts outside the window', () => {
    expect(analyzeLog([0, 10, 20, 30].map((second) => line(second)).join('\n'), 'ev-1')
      .some((finding) => finding.ruleId === 'LOG-001')).toBe(false);
    expect(analyzeLog([0, 16, 32, 48, 64].map((second) => line(second)).join('\n'), 'ev-1')
      .some((finding) => finding.ruleId === 'LOG-001')).toBe(false);
  });

  it('flags sensitive paths and reports the observed error-rate numerator and denominator', () => {
    const requests = [
      ...Array.from({ length: 5 }, (_, index) => line(index, 404, '203.0.113.7', '/.env')),
      ...Array.from({ length: 5 }, (_, index) => line(index + 5, 200, '203.0.113.7', '/home')),
    ].join('\n');
    const findings = analyzeLog(requests, 'ev-2');
    expect(findings.filter((finding) => finding.ruleId === 'LOG-002')).toHaveLength(5);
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

  it('counts all 5xx responses in the error-rate numerator', () => {
    const statuses = [501, 504, 500, 502, 503, 200, 200, 200, 200, 200];
    const requests = statuses.map((status, index) => line(index, status, '203.0.113.9', '/status')).join('\n');
    expect(analyzeLog(requests, 'ev-3').find((finding) => finding.ruleId === 'LOG-003'))
      .toMatchObject({ evidence: { count: 5 }, interpretation: expect.stringContaining('5 من أصل 10') });
  });

  it('returns no findings for empty or wholly malformed input', () => {
    expect(analyzeLog('', 'ev-1')).toEqual([]);
    expect(analyzeLog('not a log\nalso not a log', 'ev-1')).toEqual([]);
  });
});
