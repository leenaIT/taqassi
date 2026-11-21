// قواعد تحليل سجلات Apache؛ تبقى أنواع Findings متوافقة مع العقد المشترك.

import type { Finding } from '../../types/analysis';
import { parseApacheLog, type LogEntry } from './logParser';

const LOGIN_PATH = /^\/(?:api\/)?(?:login|signin|auth)(?:\/|$)/i;
const SENSITIVE_DIRECTORY_PATHS = ['/.git', '/admin', '/administrator', '/wp-admin', '/phpmyadmin'];
const ADMIN_PANEL_PATHS = ['/admin', '/administrator', '/wp-admin', '/phpmyadmin'];
const TEN_MINUTES_MS = 10 * 60_000;
const INJECTION_PATTERNS = [
  { type: 'SQLi', pattern: /'\s*or\s*1\s*=\s*1(?:\b|$)|'\s*or\s*'1'\s*=\s*'1(?:\b|$)|\bunion\s+select\b|\bsleep\s*\(/i },
  { type: 'Path traversal', pattern: /(?:\.\.\/|\.\.\\|\/etc\/passwd)/i },
  { type: 'XSS', pattern: /<script\b|javascript\s*:|\bonerror\s*=/i },
] as const;

type InjectionType = (typeof INJECTION_PATTERNS)[number]['type'];

function pathname(target: string): string {
  return target.split(/[?#]/, 1)[0];
}

function isLoginPath(target: string): boolean {
  return LOGIN_PATH.test(pathname(target));
}

function isSensitivePath(target: string): boolean {
  const path = pathname(target).toLowerCase();
  if (/^\/\.env(?:\.[^/]*)?(?:\/|$)/i.test(path)) return true;
  if (path === '/backup.zip' || /\.(?:sql|bak)$/i.test(path)) return true;
  return SENSITIVE_DIRECTORY_PATHS.some((prefix) => path === prefix || path.startsWith(`${prefix}/`));
}

function isAdminPanelPath(target: string): boolean {
  const path = pathname(target).toLowerCase();
  return ADMIN_PANEL_PATHS.some((prefix) => path === prefix || path.startsWith(`${prefix}/`));
}

function safelyDecodeTarget(target: string): string {
  const decoded = target.replace(/(?:%[\da-f]{2})+/gi, (encoded) => {
    let value = encoded;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const next = decodeURIComponent(value);
        if (next === value) break;
        value = next;
      } catch {
        break;
      }
    }
    return value;
  });
  return decoded.replace(/\+/g, ' ');
}

function isBefore(left: LogEntry, right: LogEntry): boolean {
  const difference = left.timestamp.getTime() - right.timestamp.getTime();
  return difference < 0 || (difference === 0 && left.lineNumber < right.lineNumber);
}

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
  idDiscriminator = '',
): Finding {
  const discriminator = idDiscriminator ? `-${encodeURIComponent(idDiscriminator)}` : '';
  return {
    id: `${evidenceId}-${ruleId}-${lines[0] ?? 0}${discriminator}`,
    evidenceId,
    ruleId,
    title,
    severity,
    interpretation,
    evidence: { lineNumbers: lines, snippet, ...extra },
    recommendation,
  };
}

export function getSuccessfulLoginLine(finding: Finding): number | null {
  if (finding.ruleId !== 'LOG-004') return null;
  const match = /(?:^|-)login-(\d+)$/.exec(finding.id);
  return match ? Number(match[1]) : null;
}

export function analyzeLog(text: string, evidenceId: string): Finding[] {
  const parsed = parseApacheLog(text);
  const findings: Finding[] = [];
  const loginAttempts = new Map<string, typeof parsed.entries>();
  const sensitivePaths = new Map<string, { ip: string; path: string; entries: typeof parsed.entries }>();

  for (const entry of parsed.entries) {
    if ([401, 403].includes(entry.status) && isLoginPath(entry.path)) {
      const group = loginAttempts.get(entry.ip) ?? [];
      group.push(entry);
      loginAttempts.set(entry.ip, group);
    }
    if (isSensitivePath(entry.path)) {
      const path = pathname(entry.path);
      const key = JSON.stringify([entry.ip, path]);
      const group = sensitivePaths.get(key) ?? { ip: entry.ip, path, entries: [] };
      group.entries.push(entry);
      sensitivePaths.set(key, group);
    }
  }

  for (const { ip, path, entries } of sensitivePaths.values()) {
    const lines = entries.map((entry) => entry.lineNumber);
    const successfulResponse = entries.find((entry) => entry.status === 200);
    const isAdminPanel = isAdminPanelPath(path);
    const severity: Finding['severity'] = successfulResponse && !isAdminPanel ? 'high' : 'medium';
    const responseNote = successfulResponse
      ? isAdminPanel
        ? `أعاد الخادم 200 في السطر ${successfulResponse.lineNumber}؛ وقد يكون ذلك دخول مدير شرعي.`
        : `أعاد الخادم 200 في السطر ${successfulResponse.lineNumber}.`
      : 'لم يُسجل رد 200 ضمن هذه المجموعة.';
    findings.push(
      finding(
        evidenceId,
        'LOG-002',
        `طلب إلى مسار حساس: ${path}`,
        severity,
        `جُمعت ${entries.length} طلبات من المصدر نفسه إلى المسار ${path}. ${responseNote}`,
        lines,
        `${ip} — "${entries[0].method} ${path}" (${entries.length} طلبات)`,
        'راجع سبب الطلبات واستجابات الخادم وإعدادات الوصول للمسار.',
        { sourceIp: ip, count: entries.length },
        path,
      ),
    );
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
    if ([401, 403, 404].includes(entry.status)) {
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
          `تُمثل استجابات 401/403/404 عدد ${errors.length} من أصل ${total} طلبات من المصدر نفسه (${Math.round((errors.length / total) * 100)}%). لا تُحتسب استجابات 5xx.`,
          lines,
          `${ip} — الأسطر ${lines.join(', ')}`,
          'راجع الطلبات والاستجابات المقابلة، مع مراعاة أن أخطاء العميل قد تنتج عن إعدادات أو روابط غير صحيحة.',
          { sourceIp: ip, count: errors.length },
        ),
      );
    }
  }

  const entriesByIp = new Map<string, typeof parsed.entries>();
  for (const entry of parsed.entries) {
    const group = entriesByIp.get(entry.ip) ?? [];
    group.push(entry);
    entriesByIp.set(entry.ip, group);
  }
  for (const [ip, entries] of entriesByIp) {
    const sorted = [...entries].sort(
      (a, b) => a.timestamp.getTime() - b.timestamp.getTime() || a.lineNumber - b.lineNumber,
    );
    const failedLogins = sorted.filter((entry) => [401, 403].includes(entry.status) && isLoginPath(entry.path));
    const successfulLogins = sorted.filter(
      (entry) => [200, 302].includes(entry.status) && isLoginPath(entry.path),
    );
    for (const login of successfulLogins) {
      const precedingFailures = failedLogins.filter((failure) => {
        const elapsed = login.timestamp.getTime() - failure.timestamp.getTime();
        return isBefore(failure, login) && elapsed <= TEN_MINUTES_MS;
      });
      if (precedingFailures.length < 3) continue;

      const followUp = sorted.find(
        (entry) => isBefore(login, entry) && entry.status >= 200 && entry.status < 300 && !isLoginPath(entry.path),
      );
      if (!followUp) continue;

      const lines = [
        ...precedingFailures.map((entry) => entry.lineNumber),
        login.lineNumber,
        followUp.lineNumber,
      ].sort((a, b) => a - b);
      findings.push(
        finding(
          evidenceId,
          'LOG-004',
          'دخول ناجح بعد محاولات فاشلة',
          'high',
          `تلت ${precedingFailures.length} محاولات دخول فاشلة محاولة دخول ناجحة خلال 10 دقائق؛ سطر الدخول الناجح ${login.lineNumber} وسطر الطلب اللاحق ${followUp.lineNumber}.`,
          lines,
          `${ip} — دخول ${login.status} ثم ${followUp.method} ${followUp.path} (${followUp.status})`,
          'تحقق من سجل المصادقة والجلسة المرتبطة بالطلب اللاحق قبل اتخاذ إجراء.',
          { sourceIp: ip, count: precedingFailures.length, timeframe: '10 دقائق' },
          `login-${login.lineNumber}`,
        ),
      );
    }
  }

  const injectionGroups = new Map<
    string,
    { ip: string; type: InjectionType; entries: typeof parsed.entries }
  >();
  for (const entry of parsed.entries) {
    const decodedTarget = safelyDecodeTarget(entry.path);
    for (const { type, pattern } of INJECTION_PATTERNS) {
      if (!pattern.test(decodedTarget)) continue;
      const key = JSON.stringify([entry.ip, type]);
      const group = injectionGroups.get(key) ?? { ip: entry.ip, type, entries: [] };
      group.entries.push(entry);
      injectionGroups.set(key, group);
    }
  }
  for (const { ip, type, entries } of injectionGroups.values()) {
    const lines = entries.map((entry) => entry.lineNumber);
    findings.push(
      finding(
        evidenceId,
        'LOG-005',
        'نمط حقن في الرابط',
        'medium',
        `رُصد نمط ${type} في ${entries.length} طلبات من المصدر نفسه؛ أرقام الأسطر: ${lines.join(', ')}.`,
        lines,
        `${ip} — ${entries.slice(0, 3).map((entry) => entry.path).join(' | ')}`,
        'راجع الرابط وطلب العميل في سياقهما، وتحقق من ترميز المدخلات وتعقيمها.',
        { sourceIp: ip, count: entries.length },
        type,
      ),
    );
  }
  return findings;
}
