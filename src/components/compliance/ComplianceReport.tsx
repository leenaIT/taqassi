import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import type {
  ScanApiResponse,
  ScanFinding,
  SecretFinding,
  ScanToolName,
} from '../../services/scanApi';
import taqassiLogo from '../../../attached_assets/Logo_Edit_With_Background_Removal_(2)_1795276104822.png';

interface ScanReportProps {
  result: ScanApiResponse;
  zipName: string;
  scannedAt: string;
}

const CONTROLS = [
  { id: '1-6-3-1', title: 'التطوير الآمن للتطبيقات' },
  { id: '2-8-3-1', title: 'معايير التشفير المعتمدة' },
  { id: '2-8-3-2', title: 'إدارة مفاتيح التشفير' },
] as const;

const VULNERABILITIES: Record<number, { name: ReactNode; remediation: ReactNode }> = {
  89: {
    name: <>حقن <bdi dir="ltr">SQL</bdi></>,
    remediation: <>استخدام استعلامات بمعاملات (<bdi dir="ltr" className="scan-code">Parameterized Queries</bdi>).</>,
  },
  79: {
    name: 'البرمجة عبر المواقع',
    remediation: <>استخدام <bdi dir="ltr" className="scan-code">textContent</bdi> أو ترميز المخرجات بدل <bdi dir="ltr" className="scan-code">innerHTML</bdi>.</>,
  },
  78: {
    name: 'حقن أوامر نظام التشغيل',
    remediation: <>استخدام <bdi dir="ltr" className="scan-code">subprocess</bdi> بقائمة وسائط دون <bdi dir="ltr" className="scan-code">shell</bdi> وتجنب <bdi dir="ltr" className="scan-code">os.system</bdi>.</>,
  },
  22: {
    name: 'اجتياز المسار',
    remediation: <>حل المسار (<bdi dir="ltr" className="scan-code">resolve</bdi>) ثم التحقق من أنه داخل المجلد المسموح.</>,
  },
  94: {
    name: 'حقن التعليمات البرمجية',
    remediation: <>تجنب <bdi dir="ltr" className="scan-code">exec</bdi>/<bdi dir="ltr" className="scan-code">eval</bdi> واستخدام <bdi dir="ltr" className="scan-code">ast.literal_eval</bdi> للبيانات.</>,
  },
  327: {
    name: 'استخدام خوارزمية تشفير ضعيفة',
    remediation: <>استخدام خوارزمية معتمدة مثل <bdi dir="ltr" className="scan-code">AES-GCM</bdi> بدل <bdi dir="ltr" className="scan-code">DES/ECB</bdi>.</>,
  },
  321: {
    name: 'مفتاح تشفير مكتوب داخل الكود',
    remediation: 'تحميل المفتاح من مدير أسرار أو متغير بيئة بدل تضمينه في الكود.',
  },
};

const TOOL_LABELS: Record<ScanToolName, string> = {
  semgrep: 'Semgrep',
  gitleaks: 'Gitleaks',
};

const DETECTION_TYPE_LABELS: Record<string, ReactNode> = {
  'generic-api-key': <>مفتاح <bdi dir="ltr">API</bdi> محتمل</>,
  'private-key': 'مفتاح خاص',
  'aws-access-token': <>رمز وصول <bdi dir="ltr">AWS</bdi></>,
  'github-pat': <>رمز وصول <bdi dir="ltr">GitHub</bdi></>,
  'password-in-url': 'كلمة مرور ضمن رابط',
};

interface FindingDetailsGroup {
  key: string;
  cwe: number;
  name: ReactNode;
  remediation: ReactNode | null;
  reason: string;
  lines: Array<number | null>;
  findings: ScanFinding[];
}

interface FileGroup {
  path: string | null;
  details: FindingDetailsGroup[];
}

interface ControlGroup {
  id: string;
  title: string;
  order: number;
  files: FileGroup[];
}

function groupFindings(findings: ScanFinding[]): ControlGroup[] {
  const controls = new Map<string, {
    id: string;
    title: string;
    order: number;
    files: Map<string, { path: string | null; details: Map<string, FindingDetailsGroup> }>;
  }>();

  findings.forEach((finding) => {
    const knownControl = CONTROLS.find((control) => control.id === finding.nca_control);
    const order = knownControl ? CONTROLS.indexOf(knownControl) : CONTROLS.length;
    const control = controls.get(finding.nca_control) ?? {
      id: finding.nca_control,
      title: knownControl?.title ?? 'ضابط أمني',
      order,
      files: new Map(),
    };
    controls.set(finding.nca_control, control);

    const fileKey = finding.file ?? '\u0000unknown';
    const file = control.files.get(fileKey) ?? {
      path: finding.file,
      details: new Map(),
    };
    control.files.set(fileKey, file);

    const vulnerability = VULNERABILITIES[finding.cwe];
    const detailKey = JSON.stringify([finding.cwe, finding.reason_ar]);
    const detail = file.details.get(detailKey) ?? {
      key: detailKey,
      cwe: finding.cwe,
      name: vulnerability?.name ?? 'مؤشر أمني',
      remediation: vulnerability?.remediation ?? null,
      reason: finding.reason_ar,
      lines: [],
      findings: [],
    };
    detail.findings.push(finding);
    if (!detail.lines.includes(finding.line)) detail.lines.push(finding.line);
    file.details.set(detailKey, detail);
  });

  return [...controls.values()]
    .sort((a, b) => a.order - b.order || a.id.localeCompare(b.id))
    .map((control) => ({
      id: control.id,
      title: control.title,
      order: control.order,
      files: [...control.files.values()]
        .sort((a, b) => (a.path ?? '').localeCompare(b.path ?? ''))
        .map((file) => ({
          path: file.path,
          details: [...file.details.values()]
            .sort((a, b) => a.cwe - b.cwe || a.key.localeCompare(b.key))
            .map((detail) => ({
              ...detail,
              lines: detail.lines.sort((a, b) => {
                if (a === null) return b === null ? 0 : 1;
                if (b === null) return -1;
                return a - b;
              }),
            })),
        })),
    }));
}

function FindingCard({ detail, controlId }: {
  detail: FindingDetailsGroup;
  controlId: string;
}) {
  const lineNumbers = detail.lines.filter((line): line is number => line !== null);
  const hasUnknownLine = lineNumbers.length !== detail.lines.length;

  return (
    <article
      className="scan-finding-card"
      data-control-finding={controlId}
      data-finding-count={detail.findings.length}
    >
      <header className="scan-finding-header">
        <h5>{detail.name}</h5>
        <small className="scan-cwe-tag"><bdi dir="ltr">CWE-{detail.cwe}</bdi></small>
      </header>
      <p className="scan-lines">
        <strong>الأسطر:</strong>{' '}
        {lineNumbers.length > 0 && <bdi dir="ltr">{lineNumbers.join('، ')}</bdi>}
        {hasUnknownLine && <span>{lineNumbers.length > 0 ? '، ' : ''}غير محدد</span>}
      </p>
      <p className="scan-reason"><strong>سبب الربط:</strong> <span dir="auto">{detail.reason}</span></p>
      {detail.remediation && (
        <p className="scan-fix"><strong>الإجراء المقترح:</strong> {detail.remediation}</p>
      )}
    </article>
  );
}

function SensitiveFinding({ finding }: { finding: SecretFinding }) {
  const detectionType = DETECTION_TYPE_LABELS[finding.rule_id];
  return (
    <li className="scan-secret-finding">
      <dl>
        <div>
          <dt>الملف</dt>
          <dd>{finding.file ? <bdi dir="ltr">{finding.file}</bdi> : 'غير محدد'}</dd>
        </div>
        <div>
          <dt>السطر</dt>
          <dd>{finding.line === null ? 'غير محدد' : <bdi dir="ltr">{finding.line}</bdi>}</dd>
        </div>
        <div>
          <dt>نوع البيانات المكتشفة</dt>
          <dd>{detectionType ?? <bdi dir="ltr">{finding.rule_id}</bdi>}</dd>
        </div>
      </dl>
    </li>
  );
}

export default function ComplianceReport({ result, zipName, scannedAt }: ScanReportProps) {
  const groupedFindings = groupFindings(result.linked_findings);
  const secretsDetailsRef = useRef<HTMLDetailsElement>(null);
  const secretsWasOpen = useRef<boolean | null>(null);
  const scannerEntries = Object.entries(result.tools) as Array<[ScanToolName, { status: string; message: string }]>;
  const incompleteScanners = scannerEntries.filter(([, tool]) =>
    tool.status === 'failed' || tool.status === 'timeout',
  );
  const semgrepComplete = result.tools.semgrep.status === 'ok';
  const allScansComplete = scannerEntries.every(([, tool]) => tool.status === 'ok');
  const statusLabel = allScansComplete ? 'مكتمل' : semgrepComplete ? 'جزئي' : 'غير مكتمل';
  const statusValue = allScansComplete ? 'complete' : semgrepComplete ? 'partial' : 'incomplete';

  useEffect(() => {
    const details = secretsDetailsRef.current;
    if (!details) return undefined;

    const openSensitiveSectionForPrint = () => {
      if (secretsWasOpen.current === null) secretsWasOpen.current = details.open;
      details.open = true;
    };
    const restoreSensitiveSection = () => {
      if (secretsWasOpen.current !== null) {
        details.open = secretsWasOpen.current;
        secretsWasOpen.current = null;
      }
    };

    window.addEventListener('beforeprint', openSensitiveSectionForPrint);
    window.addEventListener('afterprint', restoreSensitiveSection);
    return () => {
      window.removeEventListener('beforeprint', openSensitiveSectionForPrint);
      window.removeEventListener('afterprint', restoreSensitiveSection);
    };
  }, [result.secrets_findings.length]);

  return (
    <article className="compliance-report scan-report" dir="rtl" aria-labelledby="compliance-report-title">
      <header className="compliance-report-header scan-report-header">
        <div>
          <img className="report-logo compliance-report-logo" src={taqassiLogo} alt="تقصّي، TAQASSI" />
          <h2 id="compliance-report-title">فحص أمان الكود</h2>
          <p className="scan-report-description">
            يفحص ملفات <bdi dir="ltr">Python</bdi>، ويكشف <bdi dir="ltr">XSS</bdi> في <bdi dir="ltr">JavaScript</bdi>
          </p>
        </div>
      </header>

      <section className="compliance-report-section scan-info" aria-labelledby="scan-info-heading">
        <h3 id="scan-info-heading">ملخص الفحص</h3>
        <dl className="scan-info-grid">
          <div><dt>ملف <bdi dir="ltr">ZIP</bdi></dt><dd><bdi dir="ltr">{zipName}</bdi></dd></div>
          <div><dt>تاريخ الفحص</dt><dd><time dateTime={scannedAt}>{new Date(scannedAt).toLocaleString('ar-SA-u-nu-latn')}</time></dd></div>
          <div><dt>عدد الملفات</dt><dd>{result.fileCount}</dd></div>
          <div><dt>حالة الفحص</dt><dd><strong className="scan-status" data-status={statusValue}>{statusLabel}</strong></dd></div>
        </dl>
        {incompleteScanners.length > 0 && (
          <p className="scan-partial-tools">
            تعذّر إكمال الفحص بواسطة{' '}
            {incompleteScanners.map(([tool], index) => (
              <span key={tool}>
                {index > 0 ? '، ' : ''}
                <bdi dir="ltr">{TOOL_LABELS[tool]}</bdi>
              </span>
            ))}
            .
          </p>
        )}
      </section>

      <section className="compliance-report-section" aria-labelledby="linked-findings-heading">
        <h3 id="linked-findings-heading">المؤشرات المرتبطة بضوابط <bdi dir="ltr">NCA</bdi></h3>
        {groupedFindings.length === 0 ? (
          <p className="compliance-empty">
            {semgrepComplete
              ? <span dir="auto">لم تُسجَّل نتائج مرتبطة بضوابط NCA ضمن الأنواع المغطاة في هذا الفحص.</span>
              : <>تعذّر إكمال فحص <bdi dir="ltr">Semgrep</bdi>، لذا لا تتوفر نتيجة مكتملة.</>}
          </p>
        ) : (
          <div className="scan-controls">
            {groupedFindings.map((control) => (
              <section className="scan-control-section" key={control.id} data-control-section={control.id}>
                <header className="scan-control-heading">
                  <bdi dir="ltr">{control.id}</bdi>
                  <h4>{control.title}</h4>
                </header>
                {control.files.map((file) => (
                  <section className="scan-file-group" key={file.path ?? 'unknown'}>
                    <h5>الملف</h5>
                    <p>{file.path ? <bdi dir="ltr">{file.path}</bdi> : 'غير محدد'}</p>
                    <div className="scan-findings">
                      {file.details.map((detail) => (
                        <FindingCard key={detail.key} detail={detail} controlId={control.id} />
                      ))}
                    </div>
                  </section>
                ))}
              </section>
            ))}
          </div>
        )}
      </section>

      {result.secrets_findings.length > 0 && (
        <section className="compliance-report-section scan-secrets-section" aria-labelledby="secrets-findings-heading">
          <details ref={secretsDetailsRef} className="scan-secrets-details" dir="rtl">
            <summary id="secrets-findings-heading">
              مؤشرات بيانات حساسة في الكود
              <span className="scan-secret-count">{result.secrets_findings.length}</span>
            </summary>
            <p className="scan-secrets-note">
              تشير هذه النتائج إلى احتمال وجود بيانات حساسة داخل الكود، وتحتاج إلى مراجعة للتأكد منها.
            </p>
            <ul className="scan-secrets-list">
              {result.secrets_findings.map((finding, index) => (
                <SensitiveFinding
                  key={`${finding.rule_id}-${finding.file}-${finding.line}-${index}`}
                  finding={finding}
                />
              ))}
            </ul>
          </details>
        </section>
      )}

      <footer className="compliance-disclaimer" dir="auto">{result.disclaimer_ar}</footer>
    </article>
  );
}
