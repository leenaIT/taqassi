import { describe, expect, it } from 'vitest';
import { analyzeCase } from './analyzeCase';
import { createDemoFiles } from './demo';
import { analyzeLog } from './analysis/logRules';
import { scanPython } from './analysis/codeRules';
import { sha256 } from './forensics/hashing';

describe('case analysis integration', () => {
  it('hashes empty files and records empty text as having no parsed log lines', async () => {
    const result = await analyzeCase({ caseReference: 'EMPTY', files: [new File([], 'empty.log')] });
    expect(result.evidence[0]).toMatchObject({
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      kind: 'log',
      analysisStatus: expect.stringContaining('لم يُعثر على أسطر Apache صالحة'),
    });
    expect(result.findings).toEqual([]);
  });

  it('connects suspicious Apache and Python findings to their source evidence', async () => {
    const log = new File([
      '198.51.100.4 - - [01/Jan/2026:00:00:00 +0000] "GET /.env HTTP/1.1" 404 20 "-" "test"',
    ], 'web.log');
    const python = new File(['ADMIN_PASSWORD = "training-only"\neval(user_input)'], 'example.py');
    const result = await analyzeCase({ caseReference: 'TEST-1', files: [log, python] });
    expect(result.evidence.map((item) => item.id)).toEqual(['ev-1', 'ev-2']);
    expect(result.findings.map((finding) => [finding.ruleId, finding.evidenceId])).toEqual([
      ['LOG-002', 'ev-1'],
      ['CODE-001', 'ev-2'],
      ['CODE-002', 'ev-2'],
    ]);
    expect(result.evidence[1].sha256).toBe(await sha256(python));
  });

  it('reports a content/extension mismatch and keeps unknown formats as documentation-only', async () => {
    const mislabeledPdf = new File([new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d])], 'report.jpg');
    const unknown = new File(['opaque content'], 'payload.bin');
    const result = await analyzeCase({ caseReference: 'MISMATCH', files: [mislabeledPdf, unknown] });
    expect(result.evidence[0]).toMatchObject({
      kind: 'image',
      detectedType: 'PDF document',
      extensionMatch: false,
      metadataStatus: 'لم يُنفّذ استخراج EXIF لهذه الصيغة.',
    });
    expect(result.evidence[1]).toMatchObject({
      kind: 'other',
      detectedType: null,
      analysisStatus: 'تم توثيق الملف فقط؛ محتواه خارج نطاق محركات التحليل المحدودة.',
    });
    expect(result.findings).toEqual([]);
  });

  it('does not claim an executable renamed as a log was parsed as Apache', async () => {
    const file = new File([new Uint8Array([0x4d, 0x5a, 0, 0])], 'program.log');
    const result = await analyzeCase({ caseReference: 'UNSUPPORTED', files: [file] });
    expect(result.evidence[0]).toMatchObject({
      detectedType: 'Windows executable',
      extensionMatch: false,
      analysisStatus: expect.stringContaining('لم يُعثر على أسطر Apache صالحة'),
    });
    expect(result.findings).toEqual([]);
  });

  it('compares a supplied hash and returns malformed content as a parse limitation', async () => {
    const file = new File(['not apache'], 'broken.log');
    const goodHash = await sha256(file);
    const result = await analyzeCase({
      caseReference: 'HASH',
      files: [file],
      expectedHashes: { 'ev-1': goodHash },
    });
    expect(result.evidence[0]).toMatchObject({ expectedHash: goodHash, hashVerification: 'match' });
    expect(result.evidence[0].analysisStatus).toContain('تعذر تفسير 1 سطر');
    const mismatch = await analyzeCase({
      caseReference: 'HASH',
      files: [file],
      expectedHashes: { 'ev-1': '0'.repeat(64) },
    });
    expect(mismatch.evidence[0].hashVerification).toBe('mismatch');
  });

  it('runs the bundled demo files through the same analyzers used for uploaded files', async () => {
    const files = createDemoFiles();
    const demo = await analyzeCase({
      caseReference: 'DEMO-001',
      analystName: 'بيانات تدريبية',
      files,
      isDemo: true,
    });
    expect(demo.isDemo).toBe(true);
    expect(demo.evidence.map((item) => item.filename)).toEqual(['training-access.log', 'training-example.py']);
    expect(demo.findings.map((finding) => finding.ruleId)).toEqual([
      'LOG-002', 'LOG-002', 'LOG-001', 'LOG-003', 'CODE-001', 'CODE-002',
    ]);
    expect(demo.findings).toEqual([
      ...analyzeLog(await files[0].text(), 'ev-1'),
      ...scanPython(await files[1].text(), 'ev-2'),
    ]);
    expect(demo.evidence.map((item) => item.sha256)).toEqual(await Promise.all(files.map(sha256)));
  });

  it('does not read oversized text files into an analysis engine', async () => {
    const tooLarge = new File([new Uint8Array(10 * 1024 * 1024 + 1)], 'large.py');
    const result = await analyzeCase({ caseReference: 'LARGE', files: [tooLarge] });
    expect(result.evidence[0].error).toContain('تجاوز الملف حد 10 MB');
    expect(result.findings).toEqual([]);
    expect(result.evidence[0].sha256).toMatch(/^[a-f0-9]{64}$/);
  });
});
