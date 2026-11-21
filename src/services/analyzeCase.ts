import type {
  AnalysisStage,
  AnalyzeCaseInput,
  CaseAction,
  CaseAnalysisKind,
  CaseAnalysisRun,
  CaseCodeScan,
  CaseResult,
  Evidence,
  EvidenceKind,
  Finding,
  HashSnapshot,
} from '../types/analysis';
import { analyzeLog } from './analysis/logRules';
import { scanPython } from './analysis/codeRules';
import { parseApacheLog } from './analysis/logParser';
import { uploadZipForScan, type ScanApiResponse } from './scanApi';
import { detectFileSignature } from './forensics/fileSignature';
import { sha256, verifyHash } from './forensics/hashing';
import { extractImageMetadata } from './forensics/imageMetadata';

const imageExtensions = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'tif', 'tiff'];
const imageSignatures = new Set(['JPEG image', 'PNG image', 'WebP image', 'TIFF image']);
const maxLocalTextBytes = 10 * 1024 * 1024;

const limitations = [
  'تُعالج السجلات والصور وملفات Python محليًا؛ لا يُرفع أرشيف ZIP إلا عند طلب فحص Semgrep وGitleaks.',
  'الفحوصات مؤشرات محدودة للمراجعة وليست إثباتًا للاختراق أو صلاحية قانونية للدليل.',
  'فحص Python ساكن وقائم على أنماط محدودة وقد يفوّت حالات أو ينتج تطابقات غير ذات صلة.',
  'تحليل السجلات يدعم Apache Common/Combined فقط؛ لا تُفسر الأسطر غير المطابقة.',
  'استخراج EXIF محدود إلى وسوم الكاميرا والتاريخ والأبعاد وحقول GPS الشائعة في JPEG وPNG وWebP وTIFF؛ لا يشمل GIF. غياب البيانات لا يعني عدم وجود بيانات مخفية.',
  'توقيعات الملفات المفحوصة محدودة إلى JPEG وPNG وGIF وWebP وTIFF وPDF وZIP وملفات Windows التنفيذية.',
  'تطابق بصمتَي SHA-256 يثبت تطابق البايتات المقروءة قبل الفحص وبعده، ولا يثبت أصالة الملف أو سلامته قبل استلامه.',
];

function recordId(prefix: string): string {
  const uuid = globalThis.crypto?.randomUUID?.();
  return `${prefix}-${uuid ?? `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`}`;
}

async function captureHash(file: File): Promise<HashSnapshot | undefined> {
  try {
    return { sha256: await sha256(file), calculatedAt: new Date().toISOString() };
  } catch {
    return undefined;
  }
}

function getKind(extension: string): EvidenceKind {
  if (extension === 'py') return 'python';
  if (['log', 'txt'].includes(extension)) return 'log';
  if (imageExtensions.includes(extension)) return 'image';
  if (extension === 'zip') return 'code';
  return 'other';
}

function appendAction(
  actions: CaseAction[],
  kind: CaseAction['kind'],
  description: string,
  evidenceId?: string,
  timestamp = new Date().toISOString(),
): CaseAction[] {
  return [...actions, { id: recordId('action'), kind, description, evidenceId, timestamp }];
}

export async function registerCase(input: AnalyzeCaseInput): Promise<CaseResult> {
  const createdAt = new Date().toISOString();
  const evidence: Evidence[] = input.files.map((file, index) => {
    const id = `ev-${index + 1}`;
    const extension = file.name.includes('.') ? file.name.split('.').pop()!.toLowerCase() : '';
    return {
      id,
      file,
      filename: file.name,
      size: file.size,
      extension,
      kind: getKind(extension),
      integrityStatus: 'unverified',
      expectedHash: input.expectedHashes?.[id],
      detectedType: null,
      extensionMatch: null,
      addedAt: createdAt,
      analysisStatus: 'جاهز للتحليل عند الطلب.',
    };
  });

  await input.onStage?.('pre-hash');
  for (const item of evidence) {
    item.preAnalysisHash = await captureHash(item.file);
    if (item.expectedHash) {
      item.hashVerification = item.preAnalysisHash
        ? verifyHash(item.preAnalysisHash.sha256, item.expectedHash)
        : 'unverified';
    }
  }

  for (const item of evidence) {
    try {
      const signature = await detectFileSignature(item.file, item.extension);
      item.detectedType = signature.detectedType;
      item.extensionMatch = signature.extensionMatch;
    } catch (error) {
      item.error = error instanceof Error ? `تعذر تحديد توقيع الملف: ${error.message}` : 'تعذر تحديد توقيع الملف.';
    }
  }

  let actions = appendAction([], 'case-created', 'إنشاء القضية وإعداد مساحة العمل.', undefined, createdAt);
  for (const item of evidence) {
    actions = appendAction(actions, 'evidence-added', `إضافة الدليل: ${item.filename}`, item.id, createdAt);
  }

  return {
    caseId: recordId('case'),
    caseName: input.caseName?.trim() || input.caseReference,
    caseReference: input.caseReference,
    caseDescription: input.caseDescription?.trim() || undefined,
    createdAt,
    analystName: input.analystName,
    evidence,
    findings: [],
    analysisRuns: [],
    codeSecurityScans: [],
    actions,
    limitations: [...limitations],
    isDemo: input.isDemo,
  };
}

interface EvidenceAnalysisOutput {
  findings: Finding[];
  analysisStatus: string;
  metadata?: Record<string, unknown>;
  metadataStatus?: string;
  codeScan?: ScanApiResponse;
  summary: string;
}

async function analyzeEvidenceContent(evidence: Evidence): Promise<EvidenceAnalysisOutput> {
  const { id, file, kind, detectedType } = evidence;
  if (kind === 'code') {
    const codeScan = await uploadZipForScan(file);
    const tools = Object.values(codeScan.tools);
    const status = tools.every((tool) => tool.status === 'ok') ? 'اكتمل' : 'اكتمل جزئيًا';
    return {
      findings: [],
      analysisStatus: `${status} فحص أمان الكود باستخدام Semgrep وGitleaks.`,
      codeScan,
      summary: `عدد الملفات المفحوصة: ${codeScan.fileCount}؛ مؤشرات الكود: ${codeScan.linked_findings.length}؛ مؤشرات الأسرار المحجوبة: ${codeScan.secrets_findings.length}.`,
    };
  }

  if (kind === 'image') {
    if (detectedType && imageSignatures.has(detectedType)) {
      const metadata = (await extractImageMetadata(file)) ?? undefined;
      const metadataStatus = metadata
        ? `تم استخراج وسوم EXIF النصية الشائعة من ${detectedType}.`
        : `لم تُعثر على وسوم EXIF مدعومة في ${detectedType} أو تعذر قراءتها.`;
      return {
        findings: [],
        metadata,
        metadataStatus,
        analysisStatus: 'اكتمل فحص بيانات الصورة الوصفية. لا يشمل ذلك تحليل المحتوى المرئي أو اكتشاف البرمجيات الضارة.',
        summary: metadataStatus,
      };
    }
    const metadataStatus = detectedType
      ? 'لم يُنفّذ استخراج EXIF لهذه الصيغة.'
      : 'تعذر تحديد توقيع الصورة؛ لم تُستخرج بيانات EXIF.';
    return { findings: [], metadataStatus, analysisStatus: metadataStatus, summary: metadataStatus };
  }

  if (kind === 'log' || kind === 'python') {
    if (detectedType) {
      const analysisStatus = 'لم يُحلّل المحتوى كنص؛ توقيع الملف يشير إلى صيغة غير نصية.';
      return { findings: [], analysisStatus, summary: analysisStatus };
    }
    if (file.size > maxLocalTextBytes) {
      const analysisStatus = 'تجاوز الملف حد 10 MB المخصص لقراءة النص؛ تم حساب البصمة فقط.';
      return { findings: [], analysisStatus, summary: analysisStatus };
    }

    const text = await file.text();
    if (kind === 'log') {
      const parsed = parseApacheLog(text);
      const findings = analyzeLog(text, id);
      const malformedLineNumbers = parsed.malformedLineNumbers.length
        ? ` (الأسطر: ${parsed.malformedLineNumbers.slice(0, 10).join('، ')}${
          parsed.malformedLineNumbers.length > 10
            ? `، و ${parsed.malformedLineNumbers.length - 10} أخرى`
            : ''
        })`
        : '';
      const analysisStatus = parsed.entries.length
        ? `قُرئت ${parsed.entries.length} أسطر Apache صالحة؛ تعذر تفسير ${parsed.malformedLines} سطر${malformedLineNumbers}.`
        : `لم يُعثر على أسطر Apache صالحة؛ تعذر تفسير ${parsed.malformedLines} سطر${malformedLineNumbers}.`;
      return { findings, analysisStatus, summary: `${analysisStatus} عدد المؤشرات: ${findings.length}.` };
    }

    const findings = scanPython(text, id);
    const analysisStatus = `اكتمل الفحص الساكن المحدود؛ ${findings.length} مؤشر للمراجعة. لم يُشغّل الملف.`;
    return { findings, analysisStatus, summary: analysisStatus };
  }

  const analysisStatus = 'لا يتوفر محرك تحليل لهذا النوع؛ تم توثيق الملف فقط.';
  return { findings: [], analysisStatus, summary: analysisStatus };
}

function analysisKindFor(kind: EvidenceKind): CaseAnalysisKind | null {
  if (kind === 'image') return 'image-metadata';
  if (kind === 'log') return 'apache-log';
  if (kind === 'python') return 'python-static';
  if (kind === 'code') return 'code-security';
  return null;
}

function completedCaseScan(evidence: Evidence, result: ScanApiResponse, scannedAt: string): CaseCodeScan {
  return {
    evidenceId: evidence.id,
    filename: evidence.filename,
    status: Object.values(result.tools).every((tool) => tool.status === 'ok') ? 'completed' : 'partial',
    scannedAt,
    result,
  };
}

export async function runEvidenceAnalysis(
  caseResult: CaseResult,
  evidenceId: string,
  onStage?: (stage: AnalysisStage) => void | Promise<void>,
): Promise<{ caseResult: CaseResult; error?: string }> {
  const evidence = caseResult.evidence.find((item) => item.id === evidenceId);
  if (!evidence) return { caseResult, error: 'تعذر العثور على الدليل المحدد.' };
  const kind = analysisKindFor(evidence.kind);
  if (!kind) return { caseResult, error: 'لا يتوفر تحليل يدوي لهذا النوع من الأدلة.' };

  const startedAt = new Date().toISOString();
  const runId = recordId('analysis');
  const run: CaseAnalysisRun = { id: runId, evidenceId, kind, status: 'running', startedAt };
  const startedCase: CaseResult = {
    ...caseResult,
    analysisRuns: [...(caseResult.analysisRuns ?? []), run],
    actions: appendAction(
      caseResult.actions ?? [],
      'analysis-started',
      `بدء ${kind === 'code-security' ? 'فحص أمان الكود' : 'التحليل'} للدليل: ${evidence.filename}`,
      evidenceId,
      startedAt,
    ),
  };

  await onStage?.('pre-hash');
  const preAnalysisHash = await captureHash(evidence.file);
  try {
    await onStage?.('analysis');
    const output = await analyzeEvidenceContent(evidence);
    await onStage?.('post-hash');
    const postAnalysisHash = await captureHash(evidence.file);
    await onStage?.('verification');
    const integrityStatus = preAnalysisHash && postAnalysisHash
      ? preAnalysisHash.sha256 === postAnalysisHash.sha256 ? 'verified' : 'mismatch'
      : 'unverified';
    const completedAt = new Date().toISOString();
    const updatedEvidence: Evidence = {
      ...evidence,
      preAnalysisHash,
      postAnalysisHash,
      integrityStatus,
      hashVerification: evidence.expectedHash
        ? preAnalysisHash ? verifyHash(preAnalysisHash.sha256, evidence.expectedHash) : 'unverified'
        : evidence.hashVerification,
      analyzedAt: completedAt,
      analysisStatus: output.analysisStatus,
      metadata: output.metadata,
      metadataStatus: output.metadataStatus,
      error: undefined,
    };
    const updatedRun: CaseAnalysisRun = {
      ...run,
      status: 'completed',
      completedAt,
      summary: output.summary,
    };
    const newFindings = [
      ...(startedCase.findings.filter((finding) => finding.evidenceId !== evidenceId)),
      ...output.findings,
    ];
    let codeSecurityScans = startedCase.codeSecurityScans ?? [];
    if (output.codeScan) {
      codeSecurityScans = [
        ...codeSecurityScans.filter((scan) => scan.evidenceId !== evidenceId),
        completedCaseScan(evidence, output.codeScan, completedAt),
      ];
    }
    return {
      caseResult: {
        ...startedCase,
        evidence: startedCase.evidence.map((item) => item.id === evidenceId ? updatedEvidence : item),
        findings: newFindings,
        analysisRuns: (startedCase.analysisRuns ?? []).map((item) => item.id === runId ? updatedRun : item),
        codeSecurityScans,
        actions: appendAction(
          startedCase.actions ?? [],
          'analysis-completed',
          `اكتمل التحليل للدليل ${evidence.filename}: ${output.summary}`,
          evidenceId,
          completedAt,
        ),
      },
    };
  } catch (error) {
    const completedAt = new Date().toISOString();
    const postAnalysisHash = await captureHash(evidence.file);
    const message = error instanceof Error ? error.message : 'تعذر إكمال التحليل.';
    const updatedEvidence: Evidence = {
      ...evidence,
      preAnalysisHash,
      postAnalysisHash,
      integrityStatus: preAnalysisHash && postAnalysisHash
        ? preAnalysisHash.sha256 === postAnalysisHash.sha256 ? 'verified' : 'mismatch'
        : 'unverified',
      analyzedAt: completedAt,
      analysisStatus: 'تعذر إكمال التحليل؛ راجع رسالة الخطأ وحاول مجددًا.',
      error: message,
    };
    const updatedRun: CaseAnalysisRun = {
      ...run,
      status: 'failed',
      completedAt,
      error: message,
    };
    let codeSecurityScans = startedCase.codeSecurityScans ?? [];
    if (kind === 'code-security') {
      codeSecurityScans = [
        ...codeSecurityScans.filter((scan) => scan.evidenceId !== evidenceId),
        { evidenceId, filename: evidence.filename, status: 'failed', scannedAt: completedAt, error: message },
      ];
    }
    return {
      caseResult: {
        ...startedCase,
        evidence: startedCase.evidence.map((item) => item.id === evidenceId ? updatedEvidence : item),
        analysisRuns: (startedCase.analysisRuns ?? []).map((item) => item.id === runId ? updatedRun : item),
        codeSecurityScans,
        actions: appendAction(
          startedCase.actions ?? [],
          'analysis-failed',
          `تعذر إكمال التحليل للدليل ${evidence.filename}: ${message}`,
          evidenceId,
          completedAt,
        ),
      },
      error: message,
    };
  }
}

export async function analyzeCase(input: AnalyzeCaseInput): Promise<CaseResult> {
  const result = await registerCase(input);
  const findings: Finding[] = [];

  await input.onStage?.('analysis');
  for (const evidence of result.evidence) {
    evidence.analyzedAt = new Date().toISOString();
    try {
      if (evidence.kind === 'code') {
        evidence.analysisStatus = 'تم توثيق الأرشيف فقط؛ شغّل فحص Semgrep وGitleaks يدويًا من مساحة القضية.';
        continue;
      }
      const output = await analyzeEvidenceContent(evidence);
      findings.push(...output.findings);
      evidence.analysisStatus = output.analysisStatus;
      evidence.metadata = output.metadata;
      evidence.metadataStatus = output.metadataStatus;
    } catch (error) {
      evidence.error = error instanceof Error ? `تعذر فحص هذا الملف: ${error.message}` : 'تعذر قراءة الملف أو فحصه.';
    }
  }

  await input.onStage?.('post-hash');
  for (const item of result.evidence) {
    item.postAnalysisHash = await captureHash(item.file);
  }
  await input.onStage?.('verification');
  for (const item of result.evidence) {
    const before = item.preAnalysisHash?.sha256;
    const after = item.postAnalysisHash?.sha256;
    if (before && after) item.integrityStatus = before === after ? 'verified' : 'mismatch';
    if (item.expectedHash) item.hashVerification = before ? verifyHash(before, item.expectedHash) : 'unverified';
  }

  return { ...result, findings };
}
