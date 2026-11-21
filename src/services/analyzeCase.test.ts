import { describe, expect, it, vi } from 'vitest';
import { analyzeCase } from './analyzeCase';
import { createDemoFiles } from './demo';
import { analyzeLog, getSuccessfulLoginLine } from './analysis/logRules';
import { scanPython } from './analysis/codeRules';
import { sha256 } from './forensics/hashing';

describe('case analysis integration', () => {
  it('hashes empty files and records empty text as having no parsed log lines', async () => {
    const result = await analyzeCase({ caseReference: 'EMPTY', files: [new File([], 'empty.log')] });
    expect(result.evidence[0]).toMatchObject({
      preAnalysisHash: { sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
      postAnalysisHash: { sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
      integrityStatus: 'verified',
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
    expect(result.evidence[1].preAnalysisHash?.sha256).toBe(await sha256(python));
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
      analysisStatus: expect.stringContaining('لم يُحلّل المحتوى كنص'),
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
    expect(mismatch.evidence[0]).toMatchObject({ hashVerification: 'mismatch', integrityStatus: 'verified' });
  });

  it('lists the first ten malformed log lines and summarizes the remainder', async () => {
    const content = Array.from({ length: 12 }, (_, index) => `bad line ${index + 1}`).join('\n');
    const file = new File([content], 'broken.log');
    const result = await analyzeCase({ caseReference: 'MALFORMED', files: [file] });
    expect(result.evidence[0].analysisStatus).toBe(
      'لم يُعثر على أسطر Apache صالحة؛ تعذر تفسير 12 سطر (الأسطر: 1، 2، 3، 4، 5، 6، 7، 8، 9، 10، و 2 أخرى).',
    );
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
      'LOG-002', 'LOG-002', 'LOG-002', 'LOG-002', 'LOG-002',
      'LOG-001', 'LOG-003', 'LOG-004', 'LOG-005', 'LOG-005', 'CODE-001', 'CODE-002',
    ]);
    const sensitiveFindings = demo.findings.filter((finding) => finding.ruleId === 'LOG-002');
    expect(sensitiveFindings).toHaveLength(5);
    const successfulSensitiveFile = sensitiveFindings.find((finding) => finding.title.endsWith('/.env.bak'));
    expect(successfulSensitiveFile?.severity).toBe('high');
    expect(sensitiveFindings.filter((finding) => finding !== successfulSensitiveFile)
      .every((finding) => finding.severity === 'medium')).toBe(true);

    const successfulLogin = demo.findings.find((finding) => finding.ruleId === 'LOG-004');
    expect(successfulLogin).toBeDefined();
    expect(getSuccessfulLoginLine(successfulLogin!)).toBe(12);
    expect(demo.findings.some((finding) => finding.evidence.sourceIp === '10.0.5.21')).toBe(false);

    expect(demo.findings).toEqual([
      ...analyzeLog(await files[0].text(), 'ev-1'),
      ...scanPython(await files[1].text(), 'ev-2'),
    ]);
    const expected = await Promise.all(files.map(sha256));
    expect(demo.evidence.map((item) => item.preAnalysisHash?.sha256)).toEqual(expected);
    expect(demo.evidence.map((item) => item.postAnalysisHash?.sha256)).toEqual(expected);
    expect(demo.evidence.every((item) => item.integrityStatus === 'verified')).toBe(true);
  });

  it('does not read oversized text files into an analysis engine', async () => {
    const tooLarge = new File([new Uint8Array(10 * 1024 * 1024 + 1)], 'large.py');
    const result = await analyzeCase({ caseReference: 'LARGE', files: [tooLarge] });
    expect(result.evidence[0].error).toContain('تجاوز الملف حد 10 MB');
    expect(result.findings).toEqual([]);
    expect(result.evidence[0].preAnalysisHash?.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(result.evidence[0].integrityStatus).toBe('verified');
  });

  it('emits real case stages in order and hashes each original file twice', async () => {
    const files = [new File(['print(1)'], 'a.py'), new File(['print(2)'], 'b.py')];
    const expected = await Promise.all(files.map(sha256));
    const events: string[] = [];
    for (const file of files) {
      const readBytes = file.arrayBuffer.bind(file);
      vi.spyOn(file, 'arrayBuffer').mockImplementation(() => {
        events.push(`hash:${file.name}`);
        return readBytes();
      });
      vi.spyOn(file, 'text').mockImplementation(async () => {
        events.push(`analyze:${file.name}`);
        return 'print(0)';
      });
    }
    const result = await analyzeCase({ caseReference: 'STAGES', files, onStage: (stage) => { events.push(stage); } });
    expect(events).toEqual([
      'pre-hash', 'hash:a.py', 'hash:b.py', 'analysis', 'analyze:a.py', 'analyze:b.py',
      'post-hash', 'hash:a.py', 'hash:b.py', 'verification',
    ]);
    result.evidence.forEach((item, index) => {
      expect(item.file).toBe(files[index]);
      expect(item.preAnalysisHash?.sha256).toBe(expected[index]);
      expect(item.postAnalysisHash?.sha256).toBe(expected[index]);
      expect(Date.parse(item.preAnalysisHash!.calculatedAt)).toBeLessThanOrEqual(Date.parse(item.analyzedAt));
      expect(Date.parse(item.postAnalysisHash!.calculatedAt)).toBeGreaterThanOrEqual(Date.parse(item.analyzedAt));
    });
  });

  it('attempts the second hash and preserves the failure when analysis cannot read text', async () => {
    const file = new File(['print(1)'], 'read-error.py');
    vi.spyOn(file, 'text').mockRejectedValueOnce(new Error('read failed'));
    const { evidence } = await analyzeCase({ caseReference: 'ERROR', files: [file] });
    expect(evidence[0].error).toContain('read failed');
    expect(evidence[0].integrityStatus).toBe('verified');
    expect(evidence[0].postAnalysisHash?.sha256).toBe(evidence[0].preAnalysisHash?.sha256);
  });

  it('reports differing reads as a mismatch without changing the reference result', async () => {
    const file = new File(['one'], 'synthetic.bin');
    const originalHash = await sha256(file);
    const different = new Blob(['two']);
    vi.spyOn(file, 'arrayBuffer').mockResolvedValueOnce(await file.arrayBuffer()).mockResolvedValueOnce(await different.arrayBuffer());
    const { evidence } = await analyzeCase({ caseReference: 'MISMATCH', files: [file], expectedHashes: { 'ev-1': originalHash } });
    expect(evidence[0]).toMatchObject({
      integrityStatus: 'mismatch', hashVerification: 'match', postAnalysisHash: { sha256: await sha256(different) },
    });
  });

  it.each(['pre', 'post', 'both'])('reports integrity as unverified for a %s hash read failure', async (failed) => {
    const file = new File(['print(1)'], 'unstable.py');
    const originalHash = await sha256(file);
    const bytes = await file.arrayBuffer();
    // Node's Blob.text() also calls arrayBuffer(); isolate the digest reads.
    vi.spyOn(file, 'text').mockResolvedValue('print(1)');
    const read = vi.spyOn(file, 'arrayBuffer');
    if (failed === 'post') read.mockResolvedValueOnce(bytes).mockRejectedValueOnce(new Error('unreadable'));
    else if (failed === 'pre') read.mockRejectedValueOnce(new Error('unreadable')).mockResolvedValueOnce(bytes);
    else read.mockRejectedValue(new Error('unreadable'));
    const { evidence } = await analyzeCase({ caseReference: 'UNVERIFIED', files: [file], expectedHashes: { 'ev-1': originalHash } });
    expect(read).toHaveBeenCalledTimes(2);
    expect(evidence[0]).toMatchObject({ integrityStatus: 'unverified', hashVerification: failed === 'post' ? 'match' : 'unverified' });
    expect(evidence[0].analysisStatus).toContain('اكتمل الفحص');
  });
});
