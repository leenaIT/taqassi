import { afterEach, describe, expect, it, vi } from 'vitest';
import { registerCase, runEvidenceAnalysis } from './caseWorkspace';
import { createDemoFiles } from './demo';

function pngWithoutExif(width: number, height: number): Uint8Array {
  const bytes = new Uint8Array(45);
  const view = new DataView(bytes.buffer);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  view.setUint32(8, 13, false);
  bytes.set([73, 72, 68, 82], 12);
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  bytes.set([73, 69, 78, 68], 37);
  return bytes;
}

describe('case workspace', () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each(['http-error', 'both-tools-failed'])(
    'records %s as failure without losing evidence or hash verification',
    async (failure) => {
      const original = await registerCase({
        caseReference: 'SCAN-FAILURE',
        files: [
          new File(['PK\u0003\u0004demo'], 'vulnerable-project-sample.zip', { type: 'application/zip' }),
          new File(['untouched'], 'other.txt'),
        ],
      });
      const hashBefore = original.evidence[0].preAnalysisHash?.sha256;
      vi.stubGlobal('fetch', vi.fn(async () => failure === 'http-error'
        ? new Response(null, { status: 500 })
        : new Response(JSON.stringify({
          status: 'ok', fileCount: 1,
          tools: {
            semgrep: { status: 'failed', message: 'Scanner unavailable.' },
            gitleaks: { status: 'timeout', message: 'Scanner timed out.' },
          },
          linked_findings: [], secrets_findings: [], disclaimer_ar: 'تنويه.',
        }), { headers: { 'Content-Type': 'application/json' } })));

      const output = await runEvidenceAnalysis(original, 'ev-1');

      expect(output.error).toBeTruthy();
      expect(output.caseResult.analysisRuns?.[0].status).toBe('failed');
      expect(output.caseResult.codeSecurityScans?.[0]).toMatchObject({ status: 'failed' });
      expect(output.caseResult.codeSecurityScans?.[0].result).toBeUndefined();
      expect(output.caseResult.evidence[0]).toMatchObject({
        integrityStatus: 'verified',
        preAnalysisHash: { sha256: hashBefore },
        postAnalysisHash: { sha256: hashBefore },
      });
      expect(output.caseResult.evidence[0].file).toBe(original.evidence[0].file);
      expect(output.caseResult.evidence[1]).toBe(original.evidence[1]);
      expect(output.caseResult.actions?.at(-1)?.kind).toBe('analysis-failed');
    },
  );

  it('registers a single file without case metadata or case actions', async () => {
    const result = await registerCase({
      caseReference: '',
      files: [new File(['print(1)'], 'sample.py', { type: 'text/plain' })],
      isSingleFile: true,
    });

    expect(result.isSingleFile).toBe(true);
    expect(result.caseReference).toBe('');
    expect(result.caseName).toBe('');
    expect(result.analystName).toBeUndefined();
    expect(result.caseDescription).toBeUndefined();
    expect(result.actions).toEqual([]);
    expect(result.analysisRuns).toEqual([]);
  });

  it('registers evidence without running analyzers, then analyzes only the selected evidence', async () => {
    const result = await registerCase({
      caseName: 'قضية اختبار',
      caseReference: 'CASE-MANUAL',
      files: [
        new File([
          '203.0.113.45 - - [01/Jan/2026:00:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "test"',
        ], 'access.log', { type: 'text/plain' }),
        new File(['print(1)'], 'sample.py', { type: 'text/plain' }),
      ],
    });

    expect(result.findings).toEqual([]);
    expect(result.analysisRuns).toEqual([]);
    expect(result.evidence.every((item) => item.postAnalysisHash === undefined)).toBe(true);

    const output = await runEvidenceAnalysis(result, 'ev-1');
    expect(output.error).toBeUndefined();
    expect(output.caseResult.findings.map((finding) => finding.ruleId)).toEqual(['LOG-002']);
    expect(output.caseResult.analysisRuns?.[0]).toMatchObject({ evidenceId: 'ev-1', kind: 'apache-log', status: 'completed' });
    expect(output.caseResult.analysisRuns).toHaveLength(1);
    expect(output.caseResult.evidence[1].analyzedAt).toBeUndefined();
    expect(output.caseResult.actions?.some((action) => action.kind === 'analysis-completed')).toBe(true);
  });

  it('shows PNG dimensions without EXIF while preserving signature and hash verification', async () => {
    const result = await registerCase({
      caseReference: 'IMAGE-NO-EXIF',
      files: [new File([pngWithoutExif(640, 480).slice().buffer as ArrayBuffer], 'photo.png', { type: 'image/png' })],
    });
    const beforeHash = result.evidence[0].preAnalysisHash?.sha256;
    const output = await runEvidenceAnalysis(result, result.evidence[0].id);

    expect(output.error).toBeUndefined();
    expect(output.caseResult.evidence[0]).toMatchObject({
      detectedType: 'PNG image',
      extensionMatch: true,
      integrityStatus: 'verified',
      metadata: { imageWidth: 640, imageHeight: 480 },
      metadataStatus: expect.stringContaining('لا تتوفر وسوم EXIF أخرى مدعومة'),
    });
    expect(output.caseResult.evidence[0].preAnalysisHash?.sha256).toBe(beforeHash);
    expect(output.caseResult.evidence[0].postAnalysisHash?.sha256).toBe(beforeHash);
  });

  it('produces log indicators from the bundled demo only after the visitor starts that analysis', async () => {
    const caseResult = await registerCase({
      caseReference: 'DEMO-001',
      caseName: 'قضية تدريبية',
      files: await createDemoFiles(),
      isDemo: true,
    });
    expect(caseResult.findings).toEqual([]);

    const output = await runEvidenceAnalysis(caseResult, 'ev-2');
    expect(output.caseResult.findings.map((finding) => finding.ruleId)).toEqual(
      expect.arrayContaining(['LOG-001', 'LOG-002', 'LOG-003', 'LOG-004', 'LOG-005']),
    );
    expect(output.caseResult.findings.every((finding) => finding.evidenceId === 'ev-2')).toBe(true);
    expect(output.caseResult.codeSecurityScans).toEqual([]);
  });
});
