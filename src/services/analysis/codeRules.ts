// المسؤولة: العضوة الثانية
// TODO: CODE-001 Hardcoded Credentials, CODE-002 eval()/exec(), CODE-003 MD5/SHA-1
// يقرأ الكود كنص سطر بسطر ويتجاهل التعليقات

import type { Finding } from '../../types/analysis';

const RULES = [
  {
    id: 'CODE-001',
    pattern: /\b(?:password|passwd|api[_-]?key|secret|token)\s*=\s*(['"])(?!.{0,2}\1)[^'"]{4,}\1/i,
    title: 'قيمة سرية محتملة داخل الشيفرة',
    severity: 'high' as const,
    interpretation: 'تعيين نص ثابت لمتغير يبدو متعلقًا بكلمة مرور أو مفتاح أو سر. قد تكون القيمة اختبارية أو غير فعالة.',
    recommendation: 'تحقق يدويًا من القيمة؛ انقل الأسرار الحقيقية إلى مخزن آمن وألغِ تدويرها إذا كانت مكشوفة.',
  },
  {
    id: 'CODE-002',
    pattern: /\b(?:eval|exec)\s*\(/,
    title: 'استخدام eval أو exec',
    severity: 'medium' as const,
    interpretation: 'استُخدمت دالة تنفذ نصًا بوصفه شيفرة. لا يجري هذا الفحص تشغيل الملف ولا يحدد مصدر النص.',
    recommendation: 'راجع مصدر المدخلات والسياق، واستبدل التنفيذ الديناميكي بواجهات محددة عند الإمكان.',
  },
  {
    id: 'CODE-003',
    pattern: /\b(?:hashlib\.)?(?:md5|sha1)\s*\(/,
    title: 'استخدام دالة تجزئة قديمة',
    severity: 'low' as const,
    interpretation: 'ظهر استدعاء لـ MD5 أو SHA-1؛ قد يكون مناسبًا للتوافق أو كشف التكرار لكنه غير مناسب للتحقق الأمني من التوقيعات.',
    recommendation: 'تحقق من الغرض، واستخدم SHA-256 أو أقوى عند الحاجة إلى سلامة تشفيرية.',
  },
];

function stripInlineComment(line: string): string {
  let quote = '';
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === '\\' && quote) {
      escaped = true;
      continue;
    }
    if ((character === '"' || character === "'") && (!quote || character === quote)) {
      quote = quote ? '' : character;
      continue;
    }
    if (character === '#' && !quote) return line.slice(0, index);
  }
  return line;
}

export function scanPython(text: string, evidenceId: string): Finding[] {
  const findings: Finding[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    const code = stripInlineComment(line).replace(/(['"]{3})[\s\S]*?\1/g, '');
    const codeWithoutStrings = code.replace(/("""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g, '""');
    for (const rule of RULES) {
      const matchSource = rule.id === 'CODE-001' ? code : codeWithoutStrings;
      if (!rule.pattern.test(matchSource)) continue;
      findings.push({
        id: `${evidenceId}-${rule.id}-${index + 1}`,
        evidenceId,
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        interpretation: rule.interpretation,
        evidence: { lineNumbers: [index + 1], snippet: line.trim().slice(0, 240) },
        recommendation: rule.recommendation,
      });
    }
  });
  return findings;
}
