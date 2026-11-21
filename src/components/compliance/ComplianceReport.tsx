import type { ScanApiResponse, ScanFinding } from '../../services/scanApi';

interface ScanReportProps {
  result: ScanApiResponse;
  zipName: string;
  scannedAt: string;
}

const CONTROLS = [
  {
    id: '1-6-3-1',
    domain: 'الأمن السيبراني ضمن إدارة المشاريع',
    title: 'استخدام معايير التطوير الآمن للتطبيقات (Secure Coding Standards)',
  },
  {
    id: '2-8-3-1',
    domain: 'التشفير',
    title: 'معايير أنظمة وحلول التشفير المعتمدة والقيود المطبقة عليها (تقنياً وتنظيمياً)',
  },
  {
    id: '2-8-3-2',
    domain: 'إدارة مفاتيح التشفير',
    title: 'الإدارة الآمنة لمفاتيح التشفير خلال عمليات دورة حياتها',
  },
] as const;

const VULNERABILITIES: Record<number, { arabic: string; english: string; fix: string }> = {
  89: {
    arabic: 'حقن SQL',
    english: 'SQL Injection',
    fix: 'استخدام استعلامات بمعاملات (Parameterized Queries).',
  },
  79: {
    arabic: 'البرمجة عبر المواقع',
    english: 'Cross-Site Scripting (XSS)',
    fix: 'استخدام textContent أو ترميز المخرجات بدل innerHTML.',
  },
  78: {
    arabic: 'حقن أوامر نظام التشغيل',
    english: 'OS Command Injection',
    fix: 'استخدام subprocess بقائمة وسائط دون shell وتجنب os.system.',
  },
  22: {
    arabic: 'اجتياز المسار',
    english: 'Path Traversal',
    fix: 'حل المسار (resolve) ثم التحقق من أنه داخل المجلد المسموح.',
  },
  94: {
    arabic: 'حقن التعليمات البرمجية',
    english: 'Code Injection',
    fix: 'تجنب exec/eval واستخدام ast.literal_eval للبيانات.',
  },
  327: {
    arabic: 'استخدام خوارزمية تشفير ضعيفة',
    english: 'Use of a Broken or Risky Cryptographic Algorithm',
    fix: 'استخدام خوارزمية معتمدة مثل AES-GCM بدل DES/ECB.',
  },
  321: {
    arabic: 'مفتاح تشفير مكتوب داخل الكود',
    english: 'Use of Hard-coded Cryptographic Key',
    fix: 'تحميل المفتاح من مدير أسرار أو متغير بيئة بدل كتابته في الكود.',
  },
};

const TOOL_LABELS: Record<string, string> = {
  semgrep: 'Semgrep',
  bandit: 'Bandit',
  gitleaks: 'Gitleaks',
  osv: 'OSV-Scanner',
};

const OTHER_TOOL_ORDER = ['gitleaks', 'osv', 'bandit', 'other'] as const;

function toolLabel(tool: string): string {
  return TOOL_LABELS[tool] ?? tool;
}

function findingLocation(finding: ScanFinding) {
  if (finding.file && finding.line !== null) return `${finding.file} · ${finding.line}`;
  if (finding.file) return finding.file;
  if (finding.line !== null) return String(finding.line);
  return null;
}

function mergedBanditFindings(finding: ScanFinding, other: ScanFinding[]): ScanFinding[] {
  if (!finding.file || finding.line === null) return [];
  return other.filter((candidate) =>
    candidate.tool === 'bandit'
    && candidate.file === finding.file
    && candidate.line === finding.line,
  );
}

function ControlFindingCard({ finding, banditMatches }: {
  finding: ScanFinding;
  banditMatches: ScanFinding[];
}) {
  const vulnerability = finding.cwe === null ? undefined : VULNERABILITIES[finding.cwe];
  const location = findingLocation(finding);
  return (
    <article className="scan-finding-card" data-control-finding={finding.nca_control}>
      <header className="scan-finding-header">
        <h4>{vulnerability?.arabic ?? 'مؤشر أمني'}</h4>
        <span>{vulnerability?.english ?? 'Security finding'}</span>
      </header>
      <dl className="scan-finding-details">
        {location && <div><dt>الموقع</dt><dd><bdi dir="ltr">{location}</bdi></dd></div>}
        <div><dt>الأداة</dt><dd>{[finding.tool, ...banditMatches.map((match) => match.tool).filter((tool, index, all) => all.indexOf(tool) === index)].map(toolLabel).join('، ')}</dd></div>
        {finding.cwe !== null && <div><dt>CWE</dt><dd><bdi dir="ltr">CWE-{finding.cwe}</bdi></dd></div>}
        {finding.nca_control && <div><dt>الضابط</dt><dd><bdi dir="ltr">{finding.nca_control}</bdi></dd></div>}
      </dl>
      {banditMatches.length > 0 && <p className="scan-duplicate-note">اكتشفتها أيضًا: Bandit</p>}
      {finding.reason_ar && (
        <p className="scan-reason"><strong>سبب الربط:</strong> {finding.reason_ar}</p>
      )}
      {vulnerability && <p className="scan-fix"><strong>الإجراء المقترح:</strong> {vulnerability.fix}</p>}
    </article>
  );
}

function OtherFinding({ finding }: { finding: ScanFinding }) {
  const location = findingLocation(finding);
  return (
    <li className="scan-other-finding">
      <strong>{toolLabel(finding.tool)}</strong>
      {finding.rule_id && <bdi dir="ltr" className="scan-other-rule">{finding.rule_id}</bdi>}
      {finding.cwe !== null && <bdi dir="ltr">CWE-{finding.cwe}</bdi>}
      {location && <bdi dir="ltr" className="scan-other-location">{location}</bdi>}
      {finding.message && <p>{finding.message}</p>}
    </li>
  );
}

export default function ComplianceReport({ result, zipName, scannedAt }: ScanReportProps) {
  const toolEntries = Object.entries(result.tools);
  const failedTools = toolEntries.filter(([, item]) => item.status !== 'ok' && item.status !== 'skipped');
  const statusLabel = failedTools.length ? 'جزئي' : 'مكتمل';
  const mergedMatches = new Map<ScanFinding, ScanFinding[]>();
  const mergedBanditSet = new Set<ScanFinding>();

  for (const finding of result.linked_findings) {
    const matches = mergedBanditFindings(finding, result.other_findings);
    mergedMatches.set(finding, matches);
    matches.forEach((match) => mergedBanditSet.add(match));
  }
  const remainingOtherFindings = result.other_findings.filter((finding) => !mergedBanditSet.has(finding));
  const otherGroups = new Map<string, ScanFinding[]>();
  for (const finding of remainingOtherFindings) {
    const group = OTHER_TOOL_ORDER.includes(finding.tool as (typeof OTHER_TOOL_ORDER)[number])
      ? finding.tool
      : 'other';
    otherGroups.set(group, [...(otherGroups.get(group) ?? []), finding]);
  }

  return (
    <article className="compliance-report scan-report" dir="rtl" aria-labelledby="compliance-report-title">
      <header className="compliance-report-header scan-report-header">
        <div>
          <span className="compliance-report-brand">تقصّي <bdi dir="ltr">TAQASSI</bdi></span>
          <h2 id="compliance-report-title">تقرير نتائج فحص الكود</h2>
        </div>
      </header>

      <section className="compliance-report-section scan-info" aria-labelledby="scan-info-heading">
        <h3 id="scan-info-heading">معلومات الفحص</h3>
        <dl className="scan-info-grid">
          <div><dt>ملف ZIP</dt><dd><bdi dir="ltr">{zipName}</bdi></dd></div>
          <div><dt>تاريخ الفحص</dt><dd><time dateTime={scannedAt}>{new Date(scannedAt).toLocaleString('ar-SA')}</time></dd></div>
          <div><dt>عدد الملفات</dt><dd>{result.fileCount}</dd></div>
          <div><dt>حالة الفحص</dt><dd><strong className="scan-status" data-status={failedTools.length ? 'partial' : 'complete'}>{statusLabel}</strong></dd></div>
        </dl>
        {failedTools.length > 0 && (
          <p className="scan-partial-tools">
            الأدوات التي لم تكتمل: {failedTools.map(([tool]) => toolLabel(tool)).join('، ')}
          </p>
        )}
        <ul className="scan-tool-status-list" aria-label="حالة أدوات الفحص">
          {toolEntries.map(([tool, item]) => (
            <li key={tool}>
              <span>{toolLabel(tool)}</span>
              <strong data-status={item.status}>{item.status === 'ok' ? 'اكتمل' : item.status === 'skipped' ? 'لم يُفحص' : item.status === 'timeout' ? 'انتهت المهلة' : 'تعذّر'}</strong>
              {tool === 'osv' && item.status === 'skipped' && (
                <small>لم يُفحص: لا يوجد ملف requirements</small>
              )}
            </li>
          ))}
        </ul>
      </section>

      <section className="compliance-report-section" aria-labelledby="linked-findings-heading">
        <h3 id="linked-findings-heading">النتائج المرتبطة بضوابط NCA</h3>
        <div className="scan-controls">
          {CONTROLS.map((control) => {
            const findings = result.linked_findings.filter((finding) => finding.nca_control === control.id);
            return (
              <section className="scan-control-section" key={control.id} data-control-section={control.id}>
                <header className="scan-control-heading">
                  <bdi dir="ltr">{control.id}</bdi>
                  <h4>{control.domain}</h4>
                  <p>«{control.title}»</p>
                </header>
                {findings.length === 0 ? (
                  <p className="compliance-empty">لم تُسجَّل نتائج مرتبطة بهذا الضابط ضمن الأنواع المغطاة في هذا الفحص.</p>
                ) : (
                  <div className="scan-findings">
                    {findings.map((finding, index) => (
                      <ControlFindingCard
                        key={`${finding.tool}-${finding.rule_id}-${finding.file}-${finding.line}-${index}`}
                        finding={finding}
                        banditMatches={mergedMatches.get(finding) ?? []}
                      />
                    ))}
                  </div>
                )}
              </section>
            );
          })}
        </div>
      </section>

      <section className="compliance-report-section scan-other-section" data-section="other-findings" aria-labelledby="other-findings-heading">
        <h3 id="other-findings-heading">نتائج أمنية أخرى</h3>
        <p>هذه النتائج غير مرتبطة بأي ضابط من ضوابط NCA.</p>
        {remainingOtherFindings.length === 0 ? (
          <p className="compliance-empty">لم تُسجَّل نتائج أمنية أخرى.</p>
        ) : (
          <div className="scan-other-groups">
            {OTHER_TOOL_ORDER.map((tool) => {
              const findings = otherGroups.get(tool) ?? [];
              if (findings.length === 0) return null;
              return (
                <section className="scan-other-group" key={tool} data-tool-group={tool}>
                  <h4>{tool === 'other' ? 'أدوات أخرى' : toolLabel(tool)}</h4>
                  <ul>{findings.map((finding, index) => (
                    <OtherFinding key={`${tool}-${finding.rule_id}-${finding.file}-${finding.line}-${index}`} finding={finding} />
                  ))}</ul>
                </section>
              );
            })}
          </div>
        )}
      </section>

      <footer className="compliance-disclaimer">{result.disclaimer_ar}</footer>
    </article>
  );
}
