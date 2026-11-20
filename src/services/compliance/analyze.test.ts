import { describe, expect, it } from 'vitest';
import { analyzeProjectFiles, controlStatusForScore, severityWeight } from './analyze';

describe('ECC-2:2024 source rules', () => {
  it('detects findings across all four controls and redacts common prefixed credentials', () => {
    const result = analyzeProjectFiles([
      { path: 'src/server.js', content: [
        'const ADMIN_PASSWORD = "admin123";',
        "app.get('/admin/users', (req, res) => res.send('ok'));",
        "res.cookie('sid', token);",
        "const digest = crypto.createHash('md5').update(password).digest('hex');",
        "const key = 'hard-coded-encryption-key';",
        "const endpoint = 'http://service.example/api';",
        'const agent = new https.Agent({ rejectUnauthorized: false });',
        'const sql = "SELECT * FROM users WHERE id = " + req.query.id;',
        'element.innerHTML = req.body.name;',
        'const result = eval(req.body.expression);',
        "app.use(cors({ origin: '*' }));",
        'app.debug = true;',
        'console.log("token", accessToken);',
      ].join('\n') },
      { path: '.env', content: 'SERVICE_TOKEN=real-looking-secret-88\n' },
      { path: 'package.json', content: '{"dependencies":{"lodash":"4.17.20"}}' },
      { path: 'AndroidManifest.xml', content: '<manifest><application android:allowBackup="true" android:usesCleartextTraffic="true" /></manifest>' },
      { path: 'views/form.html', content: '<form action="/save"><input name="name"></form>' },
    ], 'Sample app');

    expect(new Set(result.findings.map((finding) => finding.controlId))).toEqual(new Set(['2-2', '2-8', '2-15', '2-7-2-10']));
    expect(result.findings.some((finding) => finding.ruleId === 'IAM-002')).toBe(true);
    expect(result.findings.some((finding) => finding.ruleId === 'DEP-001')).toBe(true);
    expect(JSON.stringify(result)).not.toContain('admin123');
    expect(JSON.stringify(result)).not.toContain('real-looking-secret-88');
    expect(result.controls).toHaveLength(4);
    expect(result.overallScore).toBe(Math.round(result.controls.reduce((sum, control) => sum + (control.score ?? 0), 0) / 4));
  });

  it('ignores comments and harmless strings while passing safe examples', () => {
    const result = analyzeProjectFiles([
      { path: 'src/safe.ts', content: [
        '// eval(req.body.value); app.debug = true;',
        'const message = "do not use eval(req.body.value) or MD5";',
        'const safeHash = crypto.createHash("sha256");',
        'app.get("/admin", authenticate, handler);',
      ].join('\n') },
    ], 'Clean');
    expect(result.findings).toHaveLength(0);
    expect(result.overallScore).toBe(100);
  });

  it('finds SQL interpolation across lines and accepts cookie flags split across lines', () => {
    const result = analyzeProjectFiles([{
      path: 'src/app.js',
      content: [
        'res.cookie("sid", token, {',
        '  secure: true,',
        '  httpOnly: true,',
        '  sameSite: "strict",',
        '});',
        'const query = "SELECT * FROM users WHERE id = "',
        '  + request.query.id;',
      ].join('\n'),
    }], 'Multiline');
    expect(result.findings.some((finding) => finding.ruleId === 'IAM-003')).toBe(false);
    expect(result.findings.some((finding) => finding.ruleId === 'WEB-001' && finding.lineNumber === 6)).toBe(true);
  });

  it('detects disabled TLS verification across callback lines', () => {
    const result = analyzeProjectFiles([{
      path: 'src/http.dart',
      content: 'badCertificateCallback: (certificate, host, port) {\n  return true;\n}',
    }], 'TLS');
    expect(result.findings.some((finding) => finding.ruleId === 'CRYPTO-004' && finding.lineNumber === 1)).toBe(true);
  });

  it('does not score unsupported content as analyzed', () => {
    const result = analyzeProjectFiles([{ path: 'assets/image.png', content: 'not source code' }], 'Unsupported');
    expect(result.scannedFileCount).toBe(0);
    expect(result.skippedFileCount).toBe(1);
    expect(result.overallScore).toBeNull();
    expect(result.findings).toHaveLength(0);
  });

  it('shows malformed package manifests as findings rather than a clean scan', () => {
    const result = analyzeProjectFiles([
      { path: 'src/app.js', content: 'export const ready = true;' },
      { path: 'package.json', content: '{"dependencies":' },
    ], 'Malformed manifest');
    expect(result.findings.some((finding) => finding.ruleId === 'DEP-002')).toBe(true);
    expect(result.dependencyReview.malformedManifests).toBe(1);
  });

  it('uses the requested critical-to-low severity weights', () => {
    expect((['critical', 'high', 'medium', 'low'] as const).map(severityWeight)).toEqual([4, 3, 2, 1]);
  });

  it('applies the requested score boundaries exactly', () => {
    expect([80, 79, 50, 49, null].map(controlStatusForScore)).toEqual([
      'compliant', 'partial', 'partial', 'noncompliant', 'not-assessed',
    ]);
  });
});
