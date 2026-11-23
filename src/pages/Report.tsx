import { useState } from 'react';
import { Link, Navigate } from 'react-router-dom';
import CodeSecurityReportSection from '../components/compliance/CodeSecurityReportSection';
import { useCase } from '../context/CaseContext';
import {
  evidenceType,
  formatSize,
  integrityLabels,
  referenceLabels,
  severityLabels,
} from '../utils/evidenceDisplay';
import { metadataLabel } from '../utils/metadataLabels';
import { buildReportSummary } from '../utils/reportSummary';
import {
  latestCompletedAnalysisRuns,
  latestCompletedCodeScans,
  summarizeCodeSecurity,
} from '../utils/reportData';
import type { CaseAnalysisKind, CaseAnalysisRun, CaseCodeScan, CaseResult, Evidence, EvidenceKind, Finding, HashSnapshot } from '../types/analysis';
import taqassiLogo from '../../attached_assets/Logo_Edit_With_Background_Removal_(2)_1795276104822.png';

function formatNumber(value: number): string {
  return value.toLocaleString('en-US');
}

function formatHashTime(timestamp: string): string {
  return new Date(timestamp).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    fractionalSecondDigits: 3,
    hourCycle: 'h23',
  });
}

function formatLines(lines?: number[]): string {
  if (!lines?.length) return '—';
  const ordered = [...new Set(lines)].sort((left, right) => left - right);
  const visible = ordered.slice(0, 10).map(formatNumber).join('، ');
  const remaining = ordered.length - 10;
  return remaining > 0 ? `${visible}، و ${formatNumber(remaining)} أخرى` : visible;
}

function ReportHash({ label, snapshot }: { label: string; snapshot?: HashSnapshot }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        {snapshot ? (
          <>
            <code dir="ltr">{snapshot.sha256}</code>
            <time dateTime={snapshot.calculatedAt}>{formatHashTime(snapshot.calculatedAt)}</time>
          </>
        ) : 'غير متاح'}
      </dd>
    </div>
  );
}

function extensionMatchLabel(match: Evidence['extensionMatch']): string {
  if (match === true) return 'متوافق';
  if (match === false) return 'غير متوافق';
  return 'غير حاسمة';
}

const analysisLabels: Record<CaseAnalysisKind, string> = {
  'image-metadata': 'استخراج بيانات الصورة',
  'apache-log': 'تحليل سجل Apache',
  'python-static': 'فحص Python الساكن',
  'code-security': 'فحص أمان الكود',
};

const evidenceAnalysisLabels: Record<EvidenceKind, string> = {
  image: 'استخراج بيانات EXIF',
  log: 'تحليل سجل Apache',
  python: 'فحص Python الساكن',
  code: 'فحص أمان الكود',
  other: 'لا يتوفر تحليل آلي',
};

function FindingEvidence({ finding }: { finding: Finding }) {
  const { snippet, sourceIp, count, timeframe } = finding.evidence;
  if (!snippet && !sourceIp && count === undefined && !timeframe) return null;

  return (
    <div className="report-finding-evidence">
      {snippet && <code dir="ltr">{snippet}</code>}
      <div className="report-finding-evidence-meta">
        {sourceIp && <span>المصدر: <bdi dir="ltr">{sourceIp}</bdi></span>}
        {count !== undefined && <span>العدد: {formatNumber(count)}</span>}
        {timeframe && <span>المدة: {timeframe}</span>}
      </div>
    </div>
  );
}

function EvidenceTable({
  evidence,
  latestRuns,
  latestCodeScans,
}: {
  evidence: Evidence[];
  latestRuns: CaseAnalysisRun[];
  latestCodeScans: CaseCodeScan[];
}) {
  const runsByEvidence = new Map(latestRuns.map((run) => [run.evidenceId, run]));
  const codeScansByEvidence = new Map(latestCodeScans.map((scan) => [scan.evidenceId, scan]));

  return (
    <div className="report-evidence-info-list">
      {evidence.map((item) => {
        const hash = item.preAnalysisHash?.sha256 ?? item.postAnalysisHash?.sha256;
        const latestRun = runsByEvidence.get(item.id);
        const codeScan = codeScansByEvidence.get(item.id);
        const latestScanAt = latestRun?.completedAt ?? codeScan?.scannedAt ?? item.analyzedAt;
        const fileCount = codeScan?.result?.fileCount
          ?? (item.kind !== 'code' && (latestRun || item.analyzedAt) ? 1 : null);
        const status = codeScan?.status === 'partial'
          ? 'جزئي'
          : codeScan?.status === 'failed' || item.error
            ? 'فشل'
            : latestRun || codeScan?.result
              ? 'مكتمل'
              : 'لم يبدأ';
        return (
          <article className="report-evidence-info-card" key={item.id}>
            <header>
              <h4><bdi dir="auto">{item.filename}</bdi></h4>
              <span>{evidenceType(item)}</span>
            </header>
            <dl>
              <div><dt>نوع التحليل</dt><dd>{latestRun ? analysisLabels[latestRun.kind] : evidenceAnalysisLabels[item.kind]}</dd></div>
              <div>
                <dt>آخر فحص</dt>
                <dd>{latestScanAt
                  ? <time dateTime={latestScanAt}>{new Date(latestScanAt).toLocaleString('ar-SA-u-nu-latn')}</time>
                  : 'لم يُجر الفحص'}</dd>
              </div>
              <div><dt>عدد الملفات المفحوصة</dt><dd>{fileCount === null ? '—' : formatNumber(fileCount)}</dd></div>
              <div><dt>سلامة بصمة SHA-256</dt><dd>{integrityLabels[item.integrityStatus].title}</dd></div>
              <div><dt>التوقيع</dt><dd>{item.detectedType || 'لا يوجد توقيع مدعوم'}</dd></div>
              <div><dt>مطابقة الامتداد</dt><dd>{extensionMatchLabel(item.extensionMatch)}</dd></div>
              <div><dt>الحجم</dt><dd><bdi dir="ltr">{formatSize(item.size)}</bdi></dd></div>
              <div><dt>SHA-256 مختصر</dt><dd>{hash ? <code dir="ltr">{hash.slice(0, 12)}</code> : 'غير متاح'}</dd></div>
              <div>
                <dt>حالة التحليل</dt>
                <dd>
                  <strong>{status}</strong>
                  {(item.error || item.analysisStatus) && <small>{item.error ?? item.analysisStatus}</small>}
                </dd>
              </div>
            </dl>
          </article>
        );
      })}
    </div>
  );
}

function HashAppendix({ evidence }: { evidence: Evidence[] }) {
  return (
    <section className="report-section" aria-labelledby="report-hashes-title">
      <h3 id="report-hashes-title">البصمات الكاملة ومقارنتها</h3>
      {evidence.length ? evidence.map((item) => (
          <article className="report-appendix-item" key={item.id}>
            <h4><bdi>{item.filename}</bdi></h4>
            <dl className="report-hash-grid">
              <ReportHash label="SHA-256 قبل التحليل" snapshot={item.preAnalysisHash} />
              <ReportHash label="SHA-256 بعد التحليل" snapshot={item.postAnalysisHash} />
              {item.expectedHash && (
                <div>
                  <dt>البصمة المرجعية</dt>
                  <dd>
                    <code dir="ltr">{item.expectedHash}</code>
                    <span>نتيجة المقارنة: {referenceLabels[item.hashVerification ?? 'unverified']}</span>
                  </dd>
                </div>
              )}
            </dl>
          </article>
      )) : <p>لا توجد أدلة لعرض بصماتها.</p>}
    </section>
  );
}

function ExifAppendix({ evidence }: { evidence: Evidence[] }) {
  const images = evidence.filter((item) => item.kind === 'image' && (item.metadataStatus || item.metadata));
  if (!images.length) return null;

  return (
    <section className="report-section" aria-labelledby="report-exif-title">
      <h3 id="report-exif-title">بيانات EXIF</h3>
      {images.map((item) => {
        const metadata = Object.entries(item.metadata ?? {});
        const hasGps = metadata.some(([key]) => key.toLowerCase().startsWith('gps'));
        return (
          <article className="report-appendix-item" key={item.id}>
            <h4><bdi>{item.filename}</bdi></h4>
            <p>{item.metadataStatus ?? 'لم يُشغّل استخراج EXIF بعد.'}</p>
            {metadata.length > 0 ? (
              <dl className="report-metadata-grid">
                {metadata.map(([key, value]) => (
                  <div key={key}>
                    <dt>{metadataLabel(key)}</dt>
                    <dd dir="auto">{String(value)}</dd>
                  </div>
                ))}
              </dl>
            ) : item.metadataStatus ? <p>لا توجد بيانات EXIF مسجلة.</p> : null}
            {hasGps && <p className="report-warning">قد تتضمن البيانات موقعًا دقيقًا؛ راجعها قبل مشاركة التقرير.</p>}
          </article>
        );
      })}
    </section>
  );
}

const imageMetadataKeys = [
  'cameraMake',
  'cameraModel',
  'dateTimeOriginal',
  'dateTime',
  'iso',
  'aperture',
  'exposureTime',
] as const;

function availableMetadataValue(value: unknown): value is string | number {
  return (typeof value === 'string' && value.trim().length > 0)
    || (typeof value === 'number' && Number.isFinite(value));
}

function validCoordinate(value: unknown, minimum: number, maximum: number): value is string | number {
  if (!availableMetadataValue(value)) return false;
  const coordinate = Number(value);
  return Number.isFinite(coordinate) && coordinate >= minimum && coordinate <= maximum;
}

function imageMetadataEntries(item: Evidence): Array<[string, string | number]> {
  const metadata = item.metadata ?? {};
  const entries = imageMetadataKeys.flatMap((key) => {
    const value = metadata[key];
    return availableMetadataValue(value) ? [[key, value] as [string, string | number]] : [];
  });
  const latitude = metadata.gpsLatitude;
  const longitude = metadata.gpsLongitude;
  if (validCoordinate(latitude, -90, 90) && validCoordinate(longitude, -180, 180)) {
    entries.push(['gpsLatitude', latitude], ['gpsLongitude', longitude]);
  }
  return entries;
}

function exifUnavailableMessage(item: Evidence): string {
  if (!item.metadataStatus && !item.analyzedAt) return 'لم يُجر استخراج البيانات الوصفية بعد.';
  if (item.metadataStatus?.includes('لا تتوفر وسوم EXIF أخرى')) return 'لا تتوفر بيانات EXIF أخرى مدعومة.';
  if (item.metadataStatus?.includes('لم يُنفّذ استخراج EXIF')) return 'لم يُنفّذ استخراج EXIF لهذه الصيغة.';
  if (item.metadataStatus?.includes('لم تُعثر على وسوم EXIF')) return 'لم تُعثر على بيانات EXIF مدعومة أو تعذرت قراءتها.';
  if (item.error || item.metadataStatus?.includes('تعذر')) return 'تعذر قراءة بيانات EXIF.';
  return 'لم تُعثر على بيانات EXIF مدعومة.';
}

function imageDimension(value: unknown): string | null {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) return null;
  return String(value);
}

function ImageInformationSection({ evidence }: { evidence: Evidence[] }) {
  return (
    <section className="report-section" aria-labelledby="image-information-title">
      <h3 id="image-information-title">معلومات الصورة</h3>
      <div className="report-evidence-info-list">
        {evidence.map((item) => {
          const width = imageDimension(item.metadata?.imageWidth);
          const height = imageDimension(item.metadata?.imageHeight);
          const dimensions = width || height
            ? `${width ?? '—'} × ${height ?? '—'} بكسل`
            : 'غير متاح';
          return (
            <article className="report-evidence-info-card" key={item.id}>
              <header><h4><bdi dir="auto">{item.filename}</bdi></h4></header>
              <dl>
                <div><dt>نوع الملف الفعلي</dt><dd>{item.detectedType ?? 'غير متاح'}</dd></div>
                <div><dt>الحجم</dt><dd><bdi dir="ltr">{formatSize(item.size)}</bdi></dd></div>
                <div><dt>الأبعاد</dt><dd>{dimensions}</dd></div>
                <div><dt>مطابقة الامتداد</dt><dd>{extensionMatchLabel(item.extensionMatch)}</dd></div>
              </dl>
            </article>
          );
        })}
      </div>
    </section>
  );
}

function ImageExifSection({ evidence }: { evidence: Evidence[] }) {
  return (
    <section className="report-section" aria-labelledby="image-exif-title">
      <h3 id="image-exif-title">بيانات EXIF</h3>
      <div className="report-evidence-info-list">
        {evidence.map((item) => {
          const metadata = imageMetadataEntries(item);
          return (
            <article className="report-evidence-info-card" key={item.id}>
              <header><h4><bdi dir="auto">{item.filename}</bdi></h4></header>
              {metadata.length ? (
                <dl className="report-metadata-grid">
                  {metadata.map(([key, value]) => (
                    <div key={key}>
                      <dt>{metadataLabel(key)}</dt>
                      <dd dir="auto">{String(value)}</dd>
                    </div>
                  ))}
                </dl>
              ) : <p className="report-empty">{exifUnavailableMessage(item)}</p>}
            </article>
          );
        })}
      </div>
    </section>
  );
}

function ImageIntegritySection({ evidence }: { evidence: Evidence[] }) {
  return (
    <section className="report-section" aria-labelledby="image-integrity-title">
      <h3 id="image-integrity-title">سلامة الدليل</h3>
      <div className="report-evidence-info-list">
        {evidence.map((item) => {
          const before = item.preAnalysisHash?.sha256;
          const after = item.postAnalysisHash?.sha256;
          const hashesMatch = before && after && before === after;
          return (
            <article className="report-evidence-info-card" key={item.id}>
              <header><h4><bdi dir="auto">{item.filename}</bdi></h4></header>
              <dl>
                <div>
                  <dt>نتيجة التحقق</dt>
                  <dd>{integrityLabels[item.integrityStatus].title}</dd>
                </div>
                {item.hashVerification && item.expectedHash && (
                  <div>
                    <dt>مطابقة البصمة المرجعية</dt>
                    <dd>{referenceLabels[item.hashVerification]}</dd>
                  </div>
                )}
                {hashesMatch ? (
                  <div className="image-full-hash">
                    <dt>بصمة SHA-256 الكاملة</dt>
                    <dd><code dir="ltr">{before}</code></dd>
                  </div>
                ) : (
                  <>
                    {before && <div className="image-full-hash"><dt>SHA-256 قبل التحليل</dt><dd><code dir="ltr">{before}</code></dd></div>}
                    {after && <div className="image-full-hash"><dt>SHA-256 بعد التحليل</dt><dd><code dir="ltr">{after}</code></dd></div>}
                    {!before && !after && <div><dt>بصمة SHA-256</dt><dd>غير متاحة</dd></div>}
                  </>
                )}
              </dl>
            </article>
          );
        })}
      </div>
    </section>
  );
}

function ImageAnalysisNotes() {
  return (
    <section className="report-section" aria-labelledby="image-analysis-notes-title">
      <h3 id="image-analysis-notes-title">ملاحظات التحليل</h3>
      <p>يقتصر الفحص على البيانات الوصفية التي أمكن استخراجها؛ ولا يشمل تحليل المحتوى المرئي أو اكتشاف البرمجيات الضارة.</p>
    </section>
  );
}

function ImageTechnicalAppendix({
  evidence,
  runs,
  actions,
}: {
  evidence: Evidence[];
  runs: CaseAnalysisRun[];
  actions: CaseResult['actions'];
}) {
  const evidenceIds = new Set(evidence.map((item) => item.id));
  const relevantRuns = runs
    .filter((run) => evidenceIds.has(run.evidenceId))
    .sort((left, right) => left.startedAt.localeCompare(right.startedAt));
  const relevantActions = (actions ?? []).filter((action) => !action.evidenceId || evidenceIds.has(action.evidenceId));
  const hasTimestamps = evidence.some((item) =>
    item.addedAt || item.analyzedAt || item.preAnalysisHash?.calculatedAt || item.postAnalysisHash?.calculatedAt);
  if (!hasTimestamps && !relevantRuns.length && !relevantActions.length) return null;

  return (
    <section className="report-appendix" aria-labelledby="image-technical-appendix-title">
      <h3 id="image-technical-appendix-title">ملحق تقني</h3>
      {hasTimestamps && (
        <section className="report-section" aria-labelledby="image-timestamps-title">
          <h3 id="image-timestamps-title">التوقيتات المسجلة</h3>
          {evidence.map((item) => (
            <article className="report-appendix-item" key={item.id}>
              <h4><bdi>{item.filename}</bdi></h4>
              <dl className="report-hash-grid">
                {item.addedAt && <div><dt>وقت إضافة الدليل</dt><dd><time dateTime={item.addedAt}>{new Date(item.addedAt).toLocaleString('ar-SA-u-nu-latn')}</time></dd></div>}
                {item.preAnalysisHash?.calculatedAt && <div><dt>وقت حساب البصمة قبل التحليل</dt><dd><time dateTime={item.preAnalysisHash.calculatedAt}>{new Date(item.preAnalysisHash.calculatedAt).toLocaleString('ar-SA-u-nu-latn')}</time></dd></div>}
                {item.analyzedAt && !relevantRuns.some((run) => run.evidenceId === item.id && run.completedAt) && <div><dt>وقت اكتمال التحليل</dt><dd><time dateTime={item.analyzedAt}>{new Date(item.analyzedAt).toLocaleString('ar-SA-u-nu-latn')}</time></dd></div>}
                {item.postAnalysisHash?.calculatedAt && <div><dt>وقت حساب البصمة بعد التحليل</dt><dd><time dateTime={item.postAnalysisHash.calculatedAt}>{new Date(item.postAnalysisHash.calculatedAt).toLocaleString('ar-SA-u-nu-latn')}</time></dd></div>}
              </dl>
            </article>
          ))}
          {relevantRuns.length > 0 && (
            <ol className="report-actions-list">
              {relevantRuns.map((run) => {
                const item = evidence.find((entry) => entry.id === run.evidenceId);
                return (
                  <li key={run.id}>
                    <span>{run.status === 'completed' ? 'اكتمل' : run.status === 'failed' ? 'فشل' : 'جارٍ'} تحليل {item?.filename ?? 'الصورة'}.</span>
                    <time dateTime={run.completedAt ?? run.startedAt}>{new Date(run.completedAt ?? run.startedAt).toLocaleString('ar-SA-u-nu-latn')}</time>
                  </li>
                );
              })}
            </ol>
          )}
        </section>
      )}
      <CaseActionsSection actions={relevantActions} />
    </section>
  );
}

function CaseActionsSection({ actions }: { actions: CaseResult['actions'] }) {
  if (!actions?.length) return null;
  return (
    <section className="report-section" aria-labelledby="report-actions-title">
      <h3 id="report-actions-title">سجل الإجراءات داخل التطبيق</h3>
      <ol className="report-actions-list">
        {[...actions].sort((left, right) => left.timestamp.localeCompare(right.timestamp)).map((action) => (
          <li key={action.id}>
            <span>{action.description}</span>
            <time dateTime={action.timestamp}>{new Date(action.timestamp).toLocaleString('ar-SA-u-nu-latn')}</time>
          </li>
        ))}
      </ol>
      <p className="report-warning">هذا سجل للتفاعلات المسجلة داخل التطبيق، ولا يُعد سلسلة حيازة قانونية.</p>
    </section>
  );
}

export default function Report({ embedded = false, evidenceId, analysisEvidenceIds }: {
  embedded?: boolean;
  evidenceId?: string;
  analysisEvidenceIds?: string[];
}) {
  const { caseResult, setAnalystNotes, setCaseResult } = useCase();
  const [generatedAt] = useState(() => new Date().toISOString());
  if (!caseResult) return <Navigate to="/intake" replace />;
  const originalCase = caseResult;
  const result = evidenceId ? {
    ...originalCase,
    evidence: originalCase.evidence.filter((item) => item.id === evidenceId),
    findings: originalCase.findings.filter((finding) => finding.evidenceId === evidenceId),
    analysisRuns: (originalCase.analysisRuns ?? []).filter((run) => run.evidenceId === evidenceId),
    codeSecurityScans: (originalCase.codeSecurityScans ?? []).filter((scan) => scan.evidenceId === evidenceId),
    actions: (originalCase.actions ?? []).filter((action) => action.evidenceId === evidenceId),
  } : analysisEvidenceIds ? {
    ...originalCase,
    evidence: originalCase.evidence.filter((item) => analysisEvidenceIds.includes(item.id)),
    findings: originalCase.findings.filter((finding) => analysisEvidenceIds.includes(finding.evidenceId)),
    analysisRuns: (originalCase.analysisRuns ?? []).filter((run) => analysisEvidenceIds.includes(run.evidenceId)),
    codeSecurityScans: (originalCase.codeSecurityScans ?? []).filter((scan) => analysisEvidenceIds.includes(scan.evidenceId)),
    actions: (originalCase.actions ?? []).filter((action) => action.evidenceId && analysisEvidenceIds.includes(action.evidenceId)),
  } : caseResult;
  const isFileReport = Boolean(evidenceId || result.isSingleFile);
  const isImageReport = result.evidence.length > 0 && result.evidence.every((item) => item.kind === 'image');
  const summary = buildReportSummary(result);
  const findingCount = result.findings.length;
  const latestRuns = latestCompletedAnalysisRuns(result.analysisRuns ?? []);
  const latestCodeScans = latestCompletedCodeScans(result.codeSecurityScans ?? []);
  const codeSecuritySummary = summarizeCodeSecurity(latestCodeScans);
  const totalIndicatorCount = findingCount + codeSecuritySummary.findingCount + codeSecuritySummary.secretCount;
  const attemptedAnalysis = (result.analysisRuns ?? []).length > 0 || (result.codeSecurityScans ?? []).length > 0;
  const hasCompletedAnalysis = latestRuns.length > 0
    || result.findings.length > 0
    || latestCodeScans.length > 0;
  const evidenceById = new Map(result.evidence.map((item) => [item.id, item]));
  const existingLimitations = [
    ...summary.limitations.general,
    ...Object.values(summary.limitations.byEvidenceType).flat(),
  ].filter((limitation) =>
    !/توقيعات الملفات المفحوصة/i.test(limitation)
    && !(limitation.includes('تطابق بصمت') && limitation.includes('SHA-256')));

  function printReport() {
    const timestamp = new Date().toISOString();
    setCaseResult({
      ...originalCase,
      actions: [...(originalCase.actions ?? []), {
        id: `action-print-${globalThis.crypto?.randomUUID?.() ?? timestamp}`,
        kind: 'report-print-requested',
        timestamp,
        description: 'طلب حفظ التقرير بصيغة PDF.',
      }],
    });
    window.setTimeout(() => window.print(), 0);
  }

  return (
    <div className={`page-shell report-page${embedded ? ' report-embedded' : ''}`}>
      <header className="page-heading report-toolbar no-print">
        <h1>معاينة تقرير {isImageReport ? 'الصورة' : isFileReport ? 'الملف' : 'القضية'}</h1>
        <button type="button" className="button button-primary" onClick={printReport}>
          حفظ التقرير PDF <span aria-hidden="true">↗</span>
        </button>
      </header>
      {!isFileReport && !isImageReport && <details className="disclosure report-notes no-print">
        <summary>ملاحظات المحلل <small>اختياري</small></summary>
        <div className="disclosure-body">
          <label className="field">
            <span>أضف ملاحظاتك للتقرير</span>
            <textarea
              value={result.analystNotes ?? ''}
              onChange={(event) => setAnalystNotes(event.target.value)}
              rows={3}
              maxLength={5000}
              dir="auto"
            />
          </label>
        </div>
      </details>}

      <article className="report-document" aria-labelledby="report-title">
        <header className="report-header">
          <div>
            <img className="report-logo" src={taqassiLogo} alt="تقصّي، TAQASSI" />
            <h2 id="report-title">{isImageReport ? 'تقرير تحليل الصورة' : isFileReport ? 'تقرير تحليل ملف رقمي' : 'تقرير فحص الأدلة الرقمية'}</h2>
          </div>
          <dl className="report-header-meta">
            {!isFileReport && !isImageReport && <>
              <div><dt>القضية</dt><dd><bdi>{result.caseName || result.caseReference}</bdi></dd></div>
              <div><dt>المرجع</dt><dd><bdi>{result.caseReference}</bdi></dd></div>
              <div><dt>المحلل</dt><dd><bdi>{result.analystName || 'غير محدد'}</bdi></dd></div>
            </>}
            <div>
              <dt>تاريخ الإنشاء</dt>
              <dd><time dateTime={generatedAt}>{new Date(generatedAt).toLocaleString('ar-SA-u-nu-latn')}</time></dd>
            </div>
          </dl>
        </header>
        {!isFileReport && !isImageReport && result.caseDescription && <p className="report-description">{result.caseDescription}</p>}

        {isImageReport ? (
          <>
            <ImageInformationSection evidence={result.evidence} />
            <ImageExifSection evidence={result.evidence} />
            <ImageIntegritySection evidence={result.evidence} />
            <ImageAnalysisNotes />
            {result.findings.length > 0 && (
              <section className="report-section" aria-labelledby="image-findings-title">
                <h3 id="image-findings-title">المؤشرات</h3>
                <ul className="report-recommendations">
                  {summary.orderedFindings.map((finding) => (
                    <li key={finding.id}>
                      <strong>{finding.title}</strong>
                      <p>{finding.interpretation}</p>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            {summary.recommendations.length > 0 && (
              <section className="report-section" aria-labelledby="image-recommendations-title">
                <h3 id="image-recommendations-title">التوصيات</h3>
                <ul className="report-recommendations">
                  {summary.recommendations.map((item) => (
                    <li key={`${item.ruleId}-${item.recommendation}`}>{item.recommendation}</li>
                  ))}
                </ul>
              </section>
            )}
            <ImageTechnicalAppendix
              evidence={result.evidence}
              runs={result.analysisRuns ?? []}
              actions={result.actions}
            />
          </>
        ) : <>
        <section className="report-section" aria-labelledby="report-summary-title">
          <h3 id="report-summary-title">ملخص التحليل</h3>
          <dl className="report-summary-grid">
            <div><dt>مؤشرات فحص أمان الكود</dt><dd>{formatNumber(codeSecuritySummary.findingCount)}</dd></div>
            <div><dt>ضوابط <bdi dir="ltr">NCA ECC</bdi> المرتبطة</dt><dd>{formatNumber(codeSecuritySummary.controlCount)}</dd></div>
            <div><dt>أسرار محتملة</dt><dd>{formatNumber(codeSecuritySummary.secretCount)}</dd></div>
            <div><dt>مؤشرات التحليل المحلي</dt><dd>{formatNumber(findingCount)}</dd></div>
            <div><dt>إجمالي المؤشرات</dt><dd>{formatNumber(totalIndicatorCount)}</dd></div>
          </dl>
        </section>

        <section className="report-section" aria-labelledby="report-evidence-title">
          <h3 id="report-evidence-title">معلومات الأدلة</h3>
          {result.evidence.length
            ? <EvidenceTable evidence={result.evidence} latestRuns={latestRuns} latestCodeScans={latestCodeScans} />
            : <p>لا توجد أدلة مرفقة بالقضية.</p>}
        </section>

        <CodeSecurityReportSection summary={codeSecuritySummary} />

        {summary.suspiciousSources.length > 0 && (
          <section className="report-section" aria-labelledby="report-sources-title">
            <h3 id="report-sources-title">المصادر المشبوهة</h3>
            <div className="report-table-wrap">
              <table className="report-table report-sources-table">
                <thead>
                  <tr>
                    <th scope="col">عنوان IP</th>
                    <th scope="col">السلوك</th>
                    <th scope="col">أعلى خطورة</th>
                    <th scope="col">عدد المؤشرات</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.suspiciousSources.map((source) => (
                    <tr key={source.sourceIp}>
                      <td><code dir="ltr">{source.sourceIp}</code></td>
                      <td><ul className="report-behaviors">{source.behaviors.map((behavior) => <li key={behavior}>{behavior}</li>)}</ul></td>
                      <td><span className={`report-severity severity-${source.severity}`}>{severityLabels[source.severity]}</span></td>
                      <td>{formatNumber(source.findingCount)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {summary.sourceTimelines.length > 0 && <section className="report-section" aria-labelledby="report-timeline-title">
          <h3 id="report-timeline-title">الخط الزمني</h3>
          {summary.sourceTimelines.length > 0 ? (
            <div className="report-source-timelines">
              {summary.sourceTimelines.map((source) => (
                <article className="report-appendix-item" key={source.sourceIp}>
                  <h4><bdi dir="ltr">{source.sourceIp}</bdi></h4>
                  {source.events.length > 0 ? (
                    <ol className="report-timeline-events">
                      {source.events.map((event) => (
                        <li key={event.findingId}>
                          السطر {formatNumber(event.lineNumber)} — {event.title} ({severityLabels[event.severity]}).
                        </li>
                      ))}
                    </ol>
                  ) : <p>لا توجد أرقام أسطر مسجلة لهذا المصدر.</p>}
                </article>
              ))}
            </div>
          ) : <p>لا توجد أحداث مرتبطة بمصدر مشبوه.</p>}
        </section>}

        {hasCompletedAnalysis && (findingCount > 0 || totalIndicatorCount === 0) && <section className="report-section" aria-labelledby="report-findings-title">
          <h3 id="report-findings-title">المؤشرات</h3>
          {findingCount ? (
            <div className="report-table-wrap">
              <table className="report-table report-findings-table">
                <thead>
                  <tr>
                    <th scope="col">#</th>
                    <th scope="col">الخطورة</th>
                    <th scope="col">القاعدة</th>
                    <th scope="col">الوصف</th>
                    <th scope="col">الملف</th>
                    <th scope="col">الأسطر</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.orderedFindings.map((finding, index) => (
                    <tr key={finding.id}>
                      <td>{formatNumber(index + 1)}</td>
                      <td><span className={`report-severity severity-${finding.severity}`}>{severityLabels[finding.severity]}</span></td>
                      <td><bdi>{finding.ruleId}</bdi></td>
                      <td>
                        <strong>{finding.title}</strong>
                        <p>{finding.interpretation}</p>
                        <FindingEvidence finding={finding} />
                      </td>
                      <td><bdi>{evidenceById.get(finding.evidenceId)?.filename ?? 'غير محدد'}</bdi></td>
                      <td><bdi>{formatLines(finding.evidence.lineNumbers)}</bdi></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <p>لم تُسجّل مؤشرات ضمن الفحوصات المنفذة.</p>}
        </section>}

        {hasCompletedAnalysis && <section className="report-section" aria-labelledby="report-recommendations-title">
          <h3 id="report-recommendations-title">التوصيات</h3>
          {summary.recommendations.length ? (
            <ul className="report-recommendations">
              {summary.recommendations.map((item) => (
                <li key={`${item.ruleId}-${item.recommendation}`}>
                  <strong><bdi>{item.ruleId}</bdi> · {item.title} ({item.count === 1 ? 'مؤشر واحد' : `${formatNumber(item.count)} مؤشرات`}):</strong>
                  {' '}{item.recommendation}
                </li>
              ))}
            </ul>
          ) : codeSecuritySummary.findingCount > 0 ? (
            <p>الإجراء المقترح متاح بجانب كل مؤشر من مؤشرات أمان الكود.</p>
          ) : codeSecuritySummary.secretCount > 0 ? (
            <p>راجع مؤشرات الأسرار المحتملة في قسم أمان الكود، دون نشر قيمها.</p>
          ) : <p>لا توجد توصيات مرتبطة بالمؤشرات.</p>}
        </section>}

        {!hasCompletedAnalysis && <section className="report-section report-empty-analysis" aria-labelledby="report-empty-analysis-title">
          <h3 id="report-empty-analysis-title">التحليل والنتائج</h3>
          <p>{attemptedAnalysis
            ? 'لم يكتمل أي تحليل بنجاح حتى الآن. راجع حالة الفحص في مساحة القضية قبل إصدار استنتاجات.'
            : 'لم يبدأ أي تحليل بعد. اختر دليلًا وشغّل الأداة المناسبة لتظهر النتائج الفعلية هنا.'}</p>
          <Link to="/case?section=analysis" className="button button-secondary">انتقل إلى التحليل</Link>
        </section>}

        <section className="report-section" aria-labelledby="report-limitations-title">
          <h3 id="report-limitations-title">النطاق والقيود والتنويه</h3>
          <ul className="report-limitations">
            {existingLimitations.map((limitation) => <li key={limitation}>{limitation}</li>)}
            {latestCodeScans.length > 0 && <>
              <li>
                ترصد قواعد <bdi dir="ltr">Semgrep</bdi> المخصصة أنماطًا محددة فقط:
                <bdi dir="ltr"> Python</bdi> (تركيب استعلام <bdi dir="ltr">SQL</bdi>، و<bdi dir="ltr">os.system</bdi>،
                وقراءة مسار <bdi dir="ltr">Pathlib</bdi> مركّب، و<bdi dir="ltr">exec</bdi>، وخوارزميات <bdi dir="ltr">DES/ARC4/ECB</bdi>،
                ومفاتيح التشفير الثابتة)؛ و<bdi dir="ltr">JavaScript</bdi> (إسناد محتوى إلى <bdi dir="ltr">innerHTML</bdi>).
              </li>
              <li>يفحص <bdi dir="ltr">Gitleaks</bdi> أنماطًا قد تشير إلى أسرار؛ تتطلب النتائج تحققًا ولا تُعرض قيمها.</li>
            </>}
            {codeSecuritySummary.disclaimers.map((disclaimer) => <li key={disclaimer}>{disclaimer}</li>)}
            <li>النتائج الآلية مؤشرات تتطلب مراجعة وتحققًا قبل اتخاذ إجراء.</li>
            <li>تطابق بصمتَي <bdi dir="ltr">SHA-256</bdi> يثبت تطابق البايتات المقاسة فقط.</li>
            <li>ربط النتائج بضوابط <bdi dir="ltr">NCA ECC</bdi> استرشادي، وليس تقييم امتثال رسميًا.</li>
            <li>لا يثبت التقرير وقوع اختراق أو هوية فاعل، ولا يمثل رأيًا قانونيًا.</li>
          </ul>
        </section>

        <section className="report-appendix" aria-labelledby="report-appendix-title">
          <h3 id="report-appendix-title">الملحق</h3>
          <HashAppendix evidence={result.evidence} />
          <ExifAppendix evidence={result.evidence} />
          <CaseActionsSection actions={result.actions} />
          {!isFileReport && <section className="report-section" aria-labelledby="report-notes-title">
            <h3 id="report-notes-title">ملاحظات المحلل</h3>
            <p className="notes-content" dir="auto">{result.analystNotes || 'لم تُضف ملاحظات.'}</p>
          </section>}
        </section>
        </>}
      </article>
      {!evidenceId && <div className="page-actions no-print">
        <Link
          to={embedded ? '/case?section=overview' : '/results'}
          className="button button-secondary"
        >
          العودة للقضية
        </Link>
      </div>}
    </div>
  );
}
