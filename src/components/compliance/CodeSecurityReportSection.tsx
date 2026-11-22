import type { CodeSecuritySummary } from '../../utils/reportData';
import { secretTypeLabel, VULNERABILITIES } from './reportPresentation';

function formatNumber(value: number): string {
  return value.toLocaleString('en-US');
}

export default function CodeSecurityReportSection({ summary }: { summary: CodeSecuritySummary }) {
  if (!summary.scans.length) return null;
  const partialScans = summary.scans.filter((scan) => scan.status === 'partial');

  return (
    <section className="report-section" aria-labelledby="report-code-security-title">
      <h3 id="report-code-security-title">مؤشرات الكود المرتبطة بضوابط <bdi dir="ltr">NCA</bdi></h3>
      {partialScans.map((scan) => (
        <p className="report-warning" key={scan.evidenceId}>
          نتائج الفحص جزئية: <bdi dir="ltr">{scan.filename}</bdi>.
        </p>
      ))}
      {summary.findingCount > 0 ? (
        <div className="report-table-wrap">
          <table className="report-table report-code-findings-table">
            <thead>
              <tr>
                <th scope="col">مؤشر الضعف</th>
                <th scope="col"><bdi dir="ltr">CWE</bdi></th>
                <th scope="col">الملف والسطر</th>
                <th scope="col">ضابط <bdi dir="ltr">NCA ECC</bdi></th>
                <th scope="col">الإجراء المقترح</th>
              </tr>
            </thead>
            <tbody>
              {summary.linkedFindings.map(({ scan, finding }, index) => {
                const display = VULNERABILITIES[finding.cwe];
                return (
                  <tr key={`${scan.evidenceId}-${finding.file}-${finding.line}-${finding.cwe}-${index}`}>
                    <td>
                      <strong>{display?.name ?? 'مؤشر أمني'}</strong>
                      <details className="report-code-mapping-details">
                        <summary>سبب الربط</summary>
                        <p>{finding.reason_ar}</p>
                      </details>
                    </td>
                    <td><bdi dir="ltr">CWE-{finding.cwe}</bdi></td>
                    <td>
                      <bdi dir="ltr">{finding.file ?? 'غير محدد'}</bdi>
                      <small>السطر: {finding.line === null ? 'غير محدد' : formatNumber(finding.line)}</small>
                    </td>
                    <td><bdi dir="ltr">{finding.nca_control}</bdi></td>
                    <td>{display?.remediation ?? 'راجع المؤشر يدويًا وتحقق من سياقه.'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="report-empty">
          {summary.secretCount > 0
            ? <>لا توجد مؤشرات <bdi dir="ltr">Semgrep</bdi> مرتبطة بضوابط <bdi dir="ltr">NCA</bdi>؛ تظهر مؤشرات الأسرار المحتملة أدناه.</>
            : <>لم تُسجّل مؤشرات مرتبطة بضوابط <bdi dir="ltr">NCA</bdi> في نتائج الفحص المتاحة.</>}
        </p>
      )}

      {summary.secretCount > 0 && (
        <section className="report-code-secrets" aria-labelledby="report-code-secrets-title">
          <h4 id="report-code-secrets-title">نتائج <bdi dir="ltr">Gitleaks</bdi>: مؤشرات أسرار محتملة</h4>
          <p>تُعرض معلومات الموقع والنوع فقط؛ لا تُعرض قيم الأسرار.</p>
          <ul>
            {summary.secretFindings.map(({ scan, finding }, index) => (
              <li key={`${scan.evidenceId}-${finding.file}-${finding.line}-${finding.rule_id}-${index}`}>
                <bdi dir="ltr">{finding.file ?? 'ملف غير محدد'}</bdi>
                <span>السطر: {finding.line === null ? 'غير محدد' : formatNumber(finding.line)}</span>
                <span>النوع: {secretTypeLabel(finding.rule_id)}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </section>
  );
}
