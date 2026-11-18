import { describe, expect, it } from 'vitest';
import { scanPython } from './codeRules';

describe('Python static analysis', () => {
  it.each([
    ['ADMIN_PASSWORD', 'high'],
    ['DB_PASSWORD', 'high'],
    ['DATABASE_PASSWORD', 'high'],
    ['API_KEY', 'high'],
    ['API_TOKEN', 'high'],
    ['SECRET_KEY', 'high'],
    ['ACCESS_TOKEN', 'high'],
    ['CLIENT_SECRET', 'high'],
    ['AWS_SECRET_ACCESS_KEY', 'high'],
  ])('detects a hardcoded credential assigned to %s', (name, severity) => {
    expect(scanPython(`${name} = "training-value-123"`, 'ev-1')).toMatchObject([
      { ruleId: 'CODE-001', severity, evidence: { lineNumbers: [1] } },
    ]);
  });

  it('detects the exact ADMIN_PASSWORD example from the audit request', () => {
    expect(scanPython('ADMIN_PASSWORD = "admin123"', 'ev-1').map((finding) => finding.ruleId)).toEqual(['CODE-001']);
    expect(scanPython('ADMIN_PASSWORD: str = "admin123"', 'ev-1').map((finding) => finding.ruleId)).toEqual(['CODE-001']);
  });

  it('detects eval, exec, and weak hashes in multiline expressions', () => {
    const findings = scanPython(
      'value = eval(\n    incoming\n)\nexec(\n    source\n)\ndigest = hashlib.sha1(\n    payload\n)',
      'ev-1',
    );
    expect(findings.map((finding) => finding.ruleId)).toEqual(['CODE-002', 'CODE-002', 'CODE-003']);
    expect(findings.map((finding) => finding.evidence.lineNumbers?.[0])).toEqual([1, 4, 7]);
  });

  it('ignores comments, ordinary strings, and multiline docstrings', () => {
    const findings = scanPython(
      [
        '# ADMIN_PASSWORD = "fake-secret"',
        'message = "ADMIN_PASSWORD = \'quoted-secret\' eval("',
        '"""',
        'ADMIN_PASSWORD = "docstring-secret"',
        'eval(source)',
        '"""',
        'print("safe") # hashlib.md5(value)',
      ].join('\n'),
      'ev-1',
    );
    expect(findings).toEqual([]);
  });

  it('detects real code after a docstring and avoids keyword substring matches', () => {
    const findings = scanPython('"""documentation\nexec(source)\n"""\nADMIN_PASSWORD = "real-test-value"\npassword_check = get_password()', 'ev-1');
    expect(findings.map((finding) => [finding.ruleId, finding.evidence.lineNumbers?.[0]])).toEqual([
      ['CODE-001', 4],
    ]);
  });

  it('does not report dynamic credential values or empty files', () => {
    expect(scanPython('ADMIN_PASSWORD = read_from_vault()\n', 'ev-1')).toEqual([]);
    expect(scanPython('', 'ev-1')).toEqual([]);
  });
});
