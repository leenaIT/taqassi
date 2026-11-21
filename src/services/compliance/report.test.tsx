import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import ComplianceReport from '../../components/compliance/ComplianceReport';
import type { ScanApiResponse, ScanFinding } from '../scanApi';

function finding(overrides: Partial<ScanFinding> = {}): ScanFinding {
  return {
    tool: 'semgrep',
    rule_id: 'server.scan.taqassi-sql-injection',
    cwe: 89,
    file: 'src/routes.ts',
    line: 7,
    message: 'A concatenated query is passed to execute.',
    nca_control: '1-6-3-1',
    reason_ar: 'سبب ربط تجريبي وصل من API.',
    ...overrides,
  };
}

function response(overrides: Partial<ScanApiResponse> = {}): ScanApiResponse {
  return {
    status: 'ok',
    fileCount: 3,
    tools: {
      semgrep: { status: 'ok', message: '' },
      bandit: { status: 'ok', message: '' },
      gitleaks: { status: 'ok', message: '' },
      osv: { status: 'ok', message: '' },
    },
    linked_findings: [finding()],
    other_findings: [],
    disclaimer_ar: 'نص التنويه القادم من API.',
    ...overrides,
  };
}

function render(result: ScanApiResponse) {
  return renderToStaticMarkup(
    <ComplianceReport result={result} zipName="project.zip" scannedAt="2026-11-21T12:00:00.000Z" />,
  );
}

describe('Arabic scanner report', () => {
  it('shows all three controls and the exact API reason in its linked card', () => {
    const controls: Array<readonly [number, string]> = [
      ...[89, 79, 78, 22, 94].map((cwe) => [cwe, '1-6-3-1'] as const),
      [327, '2-8-3-1'],
      [321, '2-8-3-2'],
    ];
    const linkedFindings = controls.map(([cwe, nca_control], index) => {
      const exactReason = `سبب ربط CWE-${cwe} كما وصل من API.`;
      return finding({
        rule_id: `server.scan.taqassi-cwe-${cwe}`,
        cwe,
        file: `src/example-${cwe}.py`,
        line: index + 1,
        nca_control,
        reason_ar: exactReason,
      });
    });
    const html = render(response({ linked_findings: linkedFindings }));
    expect(html.match(/data-control-finding/g)).toHaveLength(7);
    controls.forEach(([cwe]) => expect(html).toContain(`سبب ربط CWE-${cwe} كما وصل من API.`));
    expect(html).toContain('حقن SQL');
    expect(html).toContain('SQL Injection');
    expect(html).toContain('الأمن السيبراني ضمن إدارة المشاريع');
    expect(html).toContain('استخدام معايير التطوير الآمن للتطبيقات (Secure Coding Standards)');
    expect(html).toContain('التشفير');
    expect(html).toContain('معايير أنظمة وحلول التشفير المعتمدة والقيود المطبقة عليها (تقنياً وتنظيمياً)');
    expect(html).toContain('إدارة مفاتيح التشفير');
    expect(html).toContain('الإدارة الآمنة لمفاتيح التشفير خلال عمليات دورة حياتها');
  });

  it('always renders the three controls and their non-compliance empty copy', () => {
    const html = render(response({ linked_findings: [] }));
    expect(html.match(/data-control-section/g)).toHaveLength(3);
    expect(html.match(/لم تُسجَّل نتائج مرتبطة بهذا الضابط ضمن الأنواع المغطاة في هذا الفحص\./g)).toHaveLength(3);
  });

  it('shows API other findings only in the separate other-findings section', () => {
    const message = 'Redacted credential pattern detected.';
    const html = render(response({
      linked_findings: [finding()],
      other_findings: [finding({
        tool: 'gitleaks',
        rule_id: 'generic-api-key',
        cwe: null,
        file: 'config/example.txt',
        line: null,
        message,
        nca_control: undefined,
        reason_ar: undefined,
      })],
    }));
    const otherSectionStart = html.indexOf('data-section="other-findings"');
    expect(otherSectionStart).toBeGreaterThan(-1);
    expect(html.indexOf(message)).toBeGreaterThan(otherSectionStart);
    expect(html).toContain('نتائج أمنية أخرى');
    const otherSection = html.slice(otherSectionStart);
    expect(otherSection).not.toContain('CWE-');
    expect(otherSection).not.toContain('config/example.txt ·');
  });

  it('marks a failed tool scan as partial and names the tool', () => {
    const html = render(response({
      tools: {
        semgrep: { status: 'ok', message: '' },
        bandit: { status: 'timeout', message: 'timed out' },
        gitleaks: { status: 'ok', message: '' },
        osv: { status: 'skipped', message: 'No manifest' },
      },
    }));
    expect(html).toContain('جزئي');
    expect(html).toContain('Bandit');
    expect(html).toContain('لم يُفحص: لا يوجد ملف requirements');
  });

  it('merges a same-file-and-line Bandit result into the linked card', () => {
    const banditMessage = 'Bandit matched the same location.';
    const html = render(response({
      other_findings: [finding({
        tool: 'bandit',
        rule_id: 'B608',
        cwe: 78,
        message: banditMessage,
        nca_control: undefined,
        reason_ar: undefined,
      })],
    }));
    expect(html).toContain('اكتشفتها أيضًا: Bandit');
    expect(html).toContain('Semgrep، Bandit');
    expect(html).not.toContain(banditMessage);
  });

  it('does not render a score, grade, or severity text', () => {
    const html = render(response());
    expect(html).not.toContain('%');
    expect(html).not.toMatch(/grade|severity|خطورة|درجة/i);
  });

  it('displays the disclaimer exactly as received from the API', () => {
    const disclaimer = 'تنويه عربي من واجهة البرمجة، بالنص نفسه.';
    const html = render(response({ disclaimer_ar: disclaimer }));
    expect(html).toContain(disclaimer);
  });
});
