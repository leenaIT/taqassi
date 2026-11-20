import JSZip from 'jszip';
import { describe, expect, it } from 'vitest';
import { analyzeProjectFiles } from './analyze';
import { extractProjectArchive } from './archive';

describe('ZIP-to-report compliance pipeline', () => {
  it('scans a generated vulnerable project ZIP and calculates four control scores', async () => {
    const zip = new JSZip();
    zip.file('src/server.js', [
      'const ADMIN_PASSWORD = "demo-password-123";',
      "app.get('/admin', handler);",
      "const endpoint = 'http://example.test/api';",
      'element.innerHTML = request.body.name;',
      'const query = "SELECT * FROM users WHERE id = " + request.query.id;',
      'app.debug = true;',
    ].join('\n'));
    zip.file('package.json', '{"dependencies":{"lodash":"4.17.20"}}');
    zip.file('AndroidManifest.xml', '<application android:allowBackup="true" />');
    const buffer = await zip.generateAsync({ type: 'arraybuffer' });
    const archive = await extractProjectArchive(buffer);
    const result = analyzeProjectFiles(archive.files, 'Fixture Project', archive.skippedFileCount);

    expect(new Set(result.findings.map((finding) => finding.controlId))).toEqual(new Set(['2-2', '2-8', '2-15', '2-7-2-10']));
    expect(result.overallScore).toBe(Math.round(result.controls.reduce((sum, control) => sum + (control.score ?? 0), 0) / 4));
    expect(result.scannedFileCount).toBe(3);
    for (const control of result.controls) {
      expect(control.score).toBe(Math.round(100 * control.passedWeight / control.applicableWeight));
      expect(control.status).toBe(control.score !== null && control.score >= 80 ? 'compliant' : control.score !== null && control.score >= 50 ? 'partial' : 'noncompliant');
    }
  });
});
