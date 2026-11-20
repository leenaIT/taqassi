import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import ComplianceReport from '../../components/compliance/ComplianceReport';
import { analyzeProjectFiles } from './analyze';

describe('Arabic compliance report', () => {
  it('renders the score, control cards, redacted evidence, and the exact disclaimer', () => {
    const result = analyzeProjectFiles([{ path: 'src/app.js', content: 'const ADMIN_PASSWORD = "admin123";' }], 'تطبيق تجريبي');
    const html = renderToStaticMarkup(<ComplianceReport result={result} />);
    expect(html).toContain('تقرير فحص ECC-2:2024');
    expect(html).toContain('تطبيق تجريبي');
    expect(html.match(/compliance-control-card/g)).toHaveLength(4);
    expect(html).toContain('ADMIN_PASSWORD=[محجوب]');
    expect(html).toContain('هذا التقرير مؤشر لامتثال الكود المصدري فقط، ولا يُعد شهادة امتثال رسمية من الهيئة الوطنية للأمن السيبراني، ولا يشمل الضوابط الإدارية أو ضوابط البنية التحتية.');
  });
});
