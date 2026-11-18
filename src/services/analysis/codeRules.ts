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

interface PythonLexState {
  tripleQuote: "'" | '"' | null;
}

interface SanitizedLine {
  code: string;
  strings: string[];
}

function sanitizePythonLine(line: string, state: PythonLexState): SanitizedLine {
  let code = '';
  const strings: string[] = [];
  let index = 0;
  const addString = (value: string) => {
    const id = strings.push(value) - 1;
    code += ` __STRING_${id}__ `;
  };

  while (index < line.length) {
    if (state.tripleQuote) {
      const delimiter = state.tripleQuote.repeat(3);
      const close = line.indexOf(delimiter, index);
      if (close === -1) return { code, strings };
      index = close + 3;
      state.tripleQuote = null;
      continue;
    }

    const character = line[index];
    if (character === '#') break;
    if (character !== "'" && character !== '"') {
      code += character;
      index += 1;
      continue;
    }

    const quote = character;
    const isTriple = line.slice(index, index + 3) === quote.repeat(3);
    const contentStart = index + (isTriple ? 3 : 1);
    const delimiter = isTriple ? quote.repeat(3) : quote;
    let cursor = contentStart;
    let escaped = false;
    while (cursor < line.length) {
      if (!escaped && line.slice(cursor, cursor + delimiter.length) === delimiter) break;
      if (line[cursor] === '\\' && !escaped) escaped = true;
      else escaped = false;
      cursor += 1;
    }

    if (cursor === line.length) {
      if (isTriple) {
        state.tripleQuote = quote;
        index = line.length;
        continue;
      }
      addString(line.slice(contentStart));
      index = line.length;
      continue;
    }

    addString(line.slice(contentStart, cursor));
    index = cursor + delimiter.length;
  }
  return { code, strings };
}

function isCredentialName(name: string): boolean {
  const parts = name.toLowerCase().split(/[_-]+/);
  return parts.some((part) =>
    ['password', 'passwd', 'pwd', 'secret', 'token', 'credential', 'credentials'].includes(part),
  ) || /(?:^|_)(?:api|access|private)_?key(?:_|$)/i.test(name);
}

export function scanPython(text: string, evidenceId: string): Finding[] {
  const findings: Finding[] = [];
  const state: PythonLexState = { tripleQuote: null };
  text.split(/\r?\n/).forEach((line, index) => {
    const { code, strings } = sanitizePythonLine(line, state);
    const credentialAssignments = /\b([A-Za-z_]\w*)(?:\s*:\s*[^=]+)?\s*=\s*__STRING_(\d+)__/g;
    for (const match of code.matchAll(credentialAssignments)) {
      const value = strings[Number(match[2])];
      if (isCredentialName(match[1]) && value?.length >= 4) {
        findings.push({
          id: `${evidenceId}-CODE-001-${index + 1}`,
          evidenceId,
          ruleId: 'CODE-001',
          title: RULES[0].title,
          severity: RULES[0].severity,
          interpretation: RULES[0].interpretation,
          evidence: { lineNumbers: [index + 1], snippet: line.trim().slice(0, 240) },
          recommendation: RULES[0].recommendation,
        });
      }
    }

    for (const rule of RULES) {
      if (rule.id === 'CODE-001') continue;
      const matchSource = code;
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
