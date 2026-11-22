import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import ComplianceReport from '../../components/compliance/ComplianceReport';
import type {
  ScanApiResponse,
  ScanFinding,
  SecretFinding,
} from '../scanApi';

function finding(overrides: Partial<ScanFinding> = {}): ScanFinding {
  return {
    cwe: 89,
    file: 'src/routes.ts',
    line: 7,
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
      gitleaks: { status: 'ok', message: '' },
    },
    linked_findings: [finding()],
    secrets_findings: [],
    disclaimer_ar: 'نص التنويه القادم من API.',
    ...overrides,
  };
}

function render(result: ScanApiResponse) {
  return renderToStaticMarkup(
    <ComplianceReport result={result} zipName="project.zip" scannedAt="2026-11-21T12:00:00.000Z" />,
  );
}

describe('Arabic code security report', () => {
  it('uses the singular Arabic label for a finding line', () => {
    const html = render(response());

    expect(html).toContain('<p class="scan-lines"><strong>السطر:</strong>');
    expect(html).not.toContain('الأسطر:');
  });

  it('groups mapped findings by control, file, CWE, and matching explanation', () => {
    const controls: Array<readonly [number, string]> = [
      ...[89, 79, 78, 22, 94].map((cwe) => [cwe, '1-6-3-1'] as const),
      [327, '2-8-3-1'],
      [321, '2-8-3-2'],
    ];
    const linkedFindings = controls.map(([cwe, nca_control], index) => finding({
      cwe,
      file: `src/example-${cwe}.py`,
      line: index + 1,
      nca_control,
      reason_ar: `سبب ربط CWE-${cwe} كما وصل من API.`,
    }));
    const firstSqlFinding = linkedFindings[0];
    linkedFindings.push(
      finding({ ...firstSqlFinding, line: 8 }),
      finding({ ...firstSqlFinding, line: 9, reason_ar: 'تفسير مختلف يجب أن يبقى منفصلًا.' }),
    );

    const html = render(response({ linked_findings: linkedFindings }));

    expect(html.match(/data-control-section/g)).toHaveLength(3);
    expect(html.match(/data-control-finding/g)).toHaveLength(8);
    expect(html).toContain('data-finding-count="2"');
    expect(html).toContain('1، 8');
    expect(html).toContain('9');
    expect(html).toContain('سبب ربط CWE-89 كما وصل من API.');
    expect(html).toContain('تفسير مختلف يجب أن يبقى منفصلًا.');
    expect(html).toContain('حقن <bdi dir="ltr">SQL</bdi>');
    expect(html).toContain('CWE-89');
    expect(html).toContain('التطوير الآمن للتطبيقات');
    expect(html).toContain('معايير التشفير المعتمدة');
    expect(html).toContain('إدارة مفاتيح التشفير');
    expect(html).not.toContain('Semgrep');
    expect(html).not.toContain('taqassi-');
    expect(html).not.toContain('SQL Injection');
  });

  it('shows the exact empty message only after a successful Semgrep scan', () => {
    const html = render(response({ linked_findings: [] }));
    expect(html.match(/لم تُسجَّل نتائج مرتبطة بضوابط NCA ضمن الأنواع المغطاة في هذا الفحص\./g)).toHaveLength(1);
    expect(html).not.toContain('data-control-section');

    const incomplete = render(response({
      linked_findings: [],
      tools: {
        semgrep: { status: 'timeout', message: 'private scanner details' },
        gitleaks: { status: 'ok', message: '' },
      },
    }));
    expect(incomplete).toContain('تعذّر إكمال فحص');
    expect(incomplete).toContain('Semgrep');
    expect(incomplete).not.toContain('لم تُسجَّل نتائج مرتبطة بضوابط NCA');
    expect(incomplete).not.toContain('private scanner details');
    expect(incomplete).toContain('غير مكتمل');
  });

  it('keeps sensitive indicators collapsed and displays no secret values', () => {
    const rawSecret = 'sensitive-value-sentinel';
    const secrets = [
      {
        rule_id: 'generic-api-key',
        file: 'config/settings.py',
        line: 5,
      },
      {
        rule_id: 'unmapped-secret-type',
        file: 'src/token.py',
        line: 9,
        secret: rawSecret,
      } as SecretFinding,
    ];
    const html = render(response({ secrets_findings: secrets }));

    expect(html).toMatch(/<details class="scan-secrets-details" dir="rtl">/);
    expect(html).not.toMatch(/<details[^>]*\bopen\b/);
    expect(html).toContain('مؤشرات بيانات حساسة في الكود');
    expect(html).toContain('نوع البيانات المكتشفة');
    expect(html).toContain('مفتاح <bdi dir="ltr">API</bdi> محتمل');
    expect(html).toContain('unmapped-secret-type');
    expect(html).toContain('config/settings.py');
    expect(html).toContain('src/token.py');
    expect(html).toContain('تشير هذه النتائج إلى احتمال وجود بيانات حساسة داخل الكود، وتحتاج إلى مراجعة للتأكد منها.');
    expect(html).not.toContain(rawSecret);
    expect(html).not.toContain('Gitleaks');
  });

  it('names scanners only when they fail and shows the disclaimer verbatim', () => {
    const html = render(response({
      tools: {
        semgrep: { status: 'ok', message: '' },
        gitleaks: { status: 'timeout', message: 'private scanner details' },
      },
    }));
    expect(html).toContain('Gitleaks');
    expect(html).not.toContain('Semgrep');
    expect(html).not.toContain('private scanner details');
    expect(html).toContain('جزئي');

    const disclaimer = 'تنويه عربي من واجهة البرمجة، بالنص نفسه.';
    expect(render(response({ disclaimer_ar: disclaimer }))).toContain(disclaimer);
  });
});
