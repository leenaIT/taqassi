// المسؤولة: العضوة الثانية
// TODO: LOG-001 Repeated Login Attempts (Sliding Window)
//       LOG-002 Sensitive Paths (/admin, /.env, /.git, /wp-admin)
//       LOG-003 High Error Rate (401/403/404 من مصدر واحد)

import type { Finding } from '../../types/analysis';
import { parseApacheLog } from './logParser';

function finding(
  evidenceId: string,
  ruleId: string,
  title: string,
  severity: Finding['severity'],
  interpretation: string,
  lines: number[],
  snippet: string,
  recommendation: string,
  extra: Finding['evidence'] = {},
): Finding {
  return {
    id: `${evidenceId}-${ruleId}-${lines[0] ?? 0}`,
    evidenceId,
    ruleId,
    title,
    severity,
    interpretation,
    evidence: { lineNumbers: lines, snippet, ...extra },
    recommendation,
  };
}

export function analyzeLog(text: string, evidenceId: string): Finding[] {
  const parsed = parseApacheLog(text);
  const findings: Finding[] = [];
  const loginAttempts = new Map<string, typeof parsed.entries>();
  for (const entry of parsed.entries) {
    if ([401, 403].includes(entry.status) && /login|signin|auth/i.test(entry.path)) {
      const group = loginAttempts.get(entry.ip) ?? [];
      group.push(entry);
      loginAttempts.set(entry.ip, group);
    }
    if (/\/(?:admin|wp-admin|\.git|\.env)(?:\/|$|\?)/i.test(entry.path)) {
      findings.push(
        finding(
          evidenceId,
          'LOG-002',
          'طلب إلى مسار حساس',
          'medium',
          `سُجل طلب إلى المسار ${entry.path}. هذا مؤشر للمراجعة ولا يثبت نجاح الوصول.`,
          [entry.lineNumber],
          `${entry.ip} "${entry.method} ${entry.path}" ${entry.status}`,
          'تحقق من سبب الطلب ومن استجابة الخادم وإعدادات الوصول للمسار.',
        ),
      );
    }
  }

  for (const [ip, entries] of loginAttempts) {
    const sorted = [...entries].sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());
    let left = 0;
    for (let right = 0; right < sorted.length; right += 1) {
      while (sorted[right].timestamp.getTime() - sorted[left].timestamp.getTime() > 60_000) left += 1;
      const windowEntries = sorted.slice(left, right + 1);
      if (windowEntries.length >= 5) {
        const lines = windowEntries.map((entry) => entry.lineNumber);
        findings.push(
          finding(
            evidenceId,
            'LOG-001',
            'تكرار محاولات دخول فاشلة',
            'high',
            `رُصدت ${windowEntries.length} استجابات 401/403 لمسار مصادقة من المصدر نفسه خلال نافذة لا تتجاوز 60 ثانية. قد تكون هناك تفسيرات مشروعة.`,
            lines,
            `${ip} — الأسطر ${lines.join(', ')}`,
            'راجع سجلات المصادقة والسياق الزمني وسياسات تحديد المعدل قبل استخلاص أي نتيجة.',
            { sourceIp: ip, count: windowEntries.length, timeframe: '60 ثانية' },
          ),
        );
        break;
      }
    }
  }

  const byIp = new Map<string, typeof parsed.entries>();
  parsed.entries.forEach((entry) => {
    if ([401, 403, 404].includes(entry.status) || (entry.status >= 500 && entry.status <= 599)) {
      const group = byIp.get(entry.ip) ?? [];
      group.push(entry);
      byIp.set(entry.ip, group);
    }
  });
  for (const [ip, errors] of byIp) {
    const total = parsed.entries.filter((entry) => entry.ip === ip).length;
    if (errors.length >= 5 && errors.length / total >= 0.5) {
      const lines = errors.map((entry) => entry.lineNumber);
      findings.push(
        finding(
          evidenceId,
          'LOG-003',
          'معدل مرتفع لاستجابات الأخطاء',
          'medium',
          `تُمثل استجابات 401/403/404/5xx عدد ${errors.length} من أصل ${total} طلبات من المصدر نفسه (${Math.round((errors.length / total) * 100)}%).`,
          lines,
          `${ip} — الأسطر ${lines.join(', ')}`,
          'راجع الطلبات والاستجابات المقابلة، مع مراعاة أن أخطاء العميل قد تنتج عن إعدادات أو روابط غير صحيحة.',
          { sourceIp: ip, count: errors.length },
        ),
      );
    }
  }
  return findings;
}
