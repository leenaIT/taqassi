import type { ReactNode } from 'react';

export const VULNERABILITIES: Record<number, { name: ReactNode; remediation: ReactNode }> = {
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

const DETECTION_TYPE_LABELS: Record<string, ReactNode> = {
  'generic-api-key': <>مفتاح <bdi dir="ltr">API</bdi> محتمل</>,
  'private-key': 'مفتاح خاص',
  'aws-access-token': <>رمز وصول <bdi dir="ltr">AWS</bdi></>,
  'github-pat': <>رمز وصول <bdi dir="ltr">GitHub</bdi></>,
  'password-in-url': 'كلمة مرور ضمن رابط',
};

export function secretTypeLabel(ruleId: string): ReactNode {
  return DETECTION_TYPE_LABELS[ruleId] ?? <bdi dir="ltr">{ruleId}</bdi>;
}
