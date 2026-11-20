import { analyzeDependencies } from './dependencies';
import { isSupportedProjectPath } from './archive';
import type {
  ComplianceFinding, ComplianceResult, ComplianceSeverity, ControlId, ControlResult, ProjectSourceFile,
} from './types';

const weights: Record<ComplianceSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const controlTitles: Record<ControlId, string> = {
  '2-2': 'إدارة الهوية والتحكم بالوصول',
  '2-8': 'التشفير',
  '2-15': 'أمن تطبيقات الويب',
  '2-7-2-10': 'حماية البيانات وإدارة الثغرات',
};
const limitations = [
  'هذا فحص ساكن قائم على أنماط؛ قد ينتج إنذارات خاطئة أو يفوّت مشكلات.',
  'قاعدة الحزم ثابتة ومحدودة؛ لا تُحدّث عبر الشبكة ولا تفحص التبعيات العابرة أو ملفات القفل، وقد تختلف الإصلاحات حسب فرع الإصدار.',
  'فحص المصادقة وCSRF ومسارات الويب استدلالي ولا يتتبع تدفق البيانات الكامل.',
  'النتيجة مؤشر لمراجعة الكود وليست شهادة امتثال رسمية من الهيئة الوطنية للأمن السيبراني.',
];

interface Match {
  file: ProjectSourceFile;
  lineNumber: number;
  line: string;
}

interface ScanContext {
  files: ProjectSourceFile[];
  sources: ProjectSourceFile[];
}

interface Rule {
  id: string;
  controlId: ControlId;
  severity: ComplianceSeverity;
  description: string;
  fix: string;
  applies: (context: ScanContext) => boolean;
  find: (context: ScanContext) => Match[];
}

const commentStart = /^\s*(?:\/\/|#|\/\*|\*|<!--)/;
const isComment = (line: string) => commentStart.test(line);
const hasSources = (context: ScanContext) => context.sources.length > 0;
const hasFiles = (context: ScanContext) => context.files.length > 0;
const sourceHas = (context: ScanContext, pattern: RegExp) => context.sources.some((file) => pattern.test(file.content));
const webImplementation = (context: ScanContext) => context.sources.some((file) => /\.(?:js|jsx|ts|tsx|py|php|java|html)$/i.test(file.path));
const exposedSecret = /(?:\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^/@\s]+:[^/@\s]+@|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bAIza[A-Za-z0-9_-]{35}\b|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----)/;
function matches(files: ProjectSourceFile[], pattern: RegExp, predicate: (line: string) => boolean = () => true): Match[] {
  const output: Match[] = [];
  for (const file of files) {
    file.content.split(/\r?\n/).forEach((line, index) => {
      pattern.lastIndex = 0;
      if (!isComment(line) && pattern.test(line) && predicate(line)) output.push({ file, lineNumber: index + 1, line });
    });
  }
  return output;
}

function secretAssignment(line: string): RegExpMatchArray | null {
  return line.match(/(^|[^A-Za-z0-9])([A-Za-z0-9_-]*(?:password|passwd|pwd|api[_-]?key|token|secret|private[_-]?key))\s*[:=]\s*(?:([^"'`\s,;#]{5,})|(["'`])([^"'`]{5,})\4)/i);
}
function isCredential(line: string): boolean {
  const match = secretAssignment(line);
  const value = (match?.[3] ?? match?.[5] ?? '').toLowerCase();
  return Boolean(value)
    && !/^(?:process\.env\b|os\.getenv|env\s*\(|getenv\s*\(|\$_env)/i.test(value)
    && !/(?:placeholder|example|sample|changeme|your[_-]?|dummy|test[_-]?secret)/i.test(value)
    && !/^(?:\*+|x+|0+|123456|password|secret|token)$/i.test(value);
}
function redact(line: string): string {
  return line.replace(/(^|[^A-Za-z0-9])([A-Za-z0-9_-]*(?:password|passwd|pwd|api[_-]?key|token|secret|private[_-]?key))\s*[:=]\s*(?:([^"'`\s,;#]{5,})|(["'`])([^"'`]{5,})\4)/ig, (match, prefix: string, key: string) => {
    const secretMatch = secretAssignment(match);
    const secret = secretMatch?.[3] ?? secretMatch?.[5] ?? '';
    if (/^(?:process\.env\b|os\.getenv|env\s*\(|getenv\s*\(|\$_env)/i.test(secret)) return match;
    return `${prefix}${key}=[محجوب]`;
  }).replace(/:\/\/[^/@\s]+:[^/@\s]+@/g, '://[محجوب]@').slice(0, 240);
}
function lineMatchesWindow(file: ProjectSourceFile, pattern: RegExp, before = 0, after = 0): Match[] {
  const lines = file.content.split(/\r?\n/);
  const output: Match[] = [];
  lines.forEach((line, index) => {
    pattern.lastIndex = 0;
    if (isComment(line) || !pattern.test(line)) return;
    const window = lines.slice(Math.max(0, index - before), Math.min(lines.length, index + after + 1)).join(' ');
    output.push({ file, lineNumber: index + 1, line: window });
  });
  return output;
}
function withoutStringLiterals(line: string): string {
  return line.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, '""');
}

const rules: Rule[] = [
  {
    id: 'IAM-001', controlId: '2-2', severity: 'high',
    description: 'قد تُستخدم MD5 أو SHA-1 لتجزئة كلمات المرور.',
    fix: 'استخدم Argon2id أو bcrypt أو scrypt لإدارة كلمات المرور.',
    applies: hasSources,
    find: (context) => matches(context.sources, /(?:createHash\s*\(\s*['"`](?:md5|sha-?1)|hashlib\.(?:md5|sha1)|MessageDigest\.getInstance\s*\(\s*['"`](?:MD5|SHA-?1)|\b(?:md5|sha1)\s*\()/i,
      (line) => /(?:password|passwd|credential)/i.test(line)),
  },
  {
    id: 'IAM-002', controlId: '2-2', severity: 'critical',
    description: 'عُثر على بيانات اعتماد ثابتة محتملة داخل المصدر أو الإعدادات.',
    fix: 'أزل القيمة من المستودع ودوّرها، واستخدم مخزن أسرار وقت التشغيل.',
    applies: hasFiles, find: (context) => matches(context.files, /(?:^|[^A-Za-z0-9])[A-Za-z0-9_-]*(?:password|passwd|pwd|api[_-]?key|token|secret|private[_-]?key)\s*[:=]/i, isCredential),
  },
  {
    id: 'IAM-003', controlId: '2-2', severity: 'high',
    description: 'إعداد cookie لا يظهر فيه Secure وHttpOnly وSameSite معًا.',
    fix: 'فعّل Secure وHttpOnly وSameSite المناسب في إعداد cookie.',
    applies: hasSources,
    find: (context) => context.sources.flatMap((file) => {
      const lines = file.content.split(/\r?\n/);
      return lines.flatMap((line, index) => {
        if (isComment(line) || !/\b(?:setcookie|set_cookie|res\.cookie|cookie\s*[:=])/i.test(line)) return [];
        const optionWindow = lines.slice(index, index + 8).join(' ');
        return /\bsecure['"]?\s*[:=]\s*true\b/i.test(optionWindow) && /\bhttponly['"]?\s*[:=]\s*true\b/i.test(optionWindow) && /\bsamesite['"]?\s*[:=]\s*(?:['"](?:strict|lax|none)['"]|true\b)/i.test(optionWindow)
          ? [] : [{ file, lineNumber: index + 1, line }];
      });
    }),
  },
  {
    id: 'IAM-004', controlId: '2-2', severity: 'medium',
    description: 'يظهر استخدام للجلسات دون إعداد واضح لانتهائها.',
    fix: 'اضبط مهلة انتهاء وخمول للجلسة، وأعد التحقق من الصلاحية.',
    applies: (context) => sourceHas(context, /\bsession\b/i),
    find: (context) => context.files.some((file) => /\b(?:session[_-]?(?:timeout|expiry|expiration|lifetime)|maxAge|cookie[_-]?age|idleTimeout|expires)\b/i.test(file.content))
      ? [] : matches(context.sources, /\bsession\b/i).slice(0, 1),
  },
  {
    id: 'IAM-006', controlId: '2-2', severity: 'high',
    description: 'قد يحفظ هذا السطر كلمة المرور الواردة دون تجزئة مخصصة.',
    fix: 'استخدم Argon2id أو bcrypt أو scrypt قبل حفظ كلمة المرور.',
    applies: (context) => sourceHas(context, /\b(?:password|passwd)\b/i),
    find: (context) => matches(context.sources, /\b(?:save|create|insert|update)\s*\(.{0,150}\b(?:password|passwd)\s*[=:]\s*(?:req(?:uest)?\b|\$_(?:POST|REQUEST)\b)/i,
      (line) => !/\b(?:bcrypt|argon2(?:id)?|scrypt|password_hash)\b/i.test(line)),
  },
  {
    id: 'IAM-005', controlId: '2-2', severity: 'high',
    description: 'قد يعرّف مسارًا حساسًا دون ظهور تحقق قريب من المصادقة.',
    fix: 'تحقق من حماية المسار بالتفويض والمصادقة؛ الفحص لا يتتبع التنفيذ.',
    applies: (context) => sourceHas(context, /\/(?:admin|private|dashboard|manage|internal|settings|users?)/i),
    find: (context) => context.sources.flatMap((file) => {
      const route = /(?:\.(?:get|post|put|delete|patch|route)\s*\(\s*|@(?:app|router)\.route\s*\(\s*)['"`](\/(?:admin|private|dashboard|manage|internal|settings|users?)(?:\/[^'"`]*)?)/i;
      const auth = /\b(?:auth|authenticate|authorization|authorize|isAuthenticated|requireLogin|login_required|jwt|middleware|permission)\b/i;
      const lines = file.content.split(/\r?\n/);
      return lines.flatMap((line, index) => {
        if (isComment(line) || !route.test(line)) return [];
        return auth.test(lines.slice(Math.max(0, index - 3), Math.min(lines.length, index + 6)).join(' '))
          ? [] : [{ file, lineNumber: index + 1, line }];
      });
    }),
  },
  {
    id: 'CRYPTO-001', controlId: '2-8', severity: 'high',
    description: 'عُثر على خوارزمية تشفير أو تجزئة ضعيفة.',
    fix: 'استبدلها بخوارزمية حديثة مناسبة للغرض وتجنب ECB.',
    applies: hasSources,
    find: (context) => matches(context.sources, /(?:createHash\s*\(\s*['"`](?:md5|sha-?1)|hashlib\.(?:md5|sha1)|MessageDigest\.getInstance\s*\(\s*['"`](?:MD5|SHA-?1)|(?:Cipher|cipher|crypto)[^;\n]{0,80}\b(?:DES|3DES|RC4|ECB)\b)/i),
  },
  {
    id: 'CRYPTO-002', controlId: '2-8', severity: 'critical',
    description: 'قد يكون مفتاح تشفير أو IV ثابتًا داخل المصدر.',
    fix: 'انقل المفتاح إلى مخزن آمن ودوّره عند الحاجة.',
    applies: hasSources,
    find: (context) => matches(context.sources, /\b(?:encryption[_-]?(?:key|secret)|secret[_-]?key|cipher[_-]?key|iv)\b\s*[:=]\s*["'`][^"'`]{8,}["'`]/i),
  },
  {
    id: 'CRYPTO-003', controlId: '2-8', severity: 'medium',
    description: 'عُثر على رابط HTTP غير مشفر.',
    fix: 'استخدم HTTPS للاتصال بالخدمات وتحقق من الروابط المحلية والتوثيق.',
    applies: hasFiles,
    find: (context) => matches(context.files, /http:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b)[^\s"'`<>]+/i),
  },
  {
    id: 'CRYPTO-004', controlId: '2-8', severity: 'high',
    description: 'قد يكون التحقق من شهادة TLS معطّلًا.',
    fix: 'أعد التحقق من الشهادات ولا تتجاوز أخطاء TLS في الإنتاج.',
    applies: hasSources,
    find: (context) => context.sources.flatMap((file) => {
      const lines = file.content.split(/\r?\n/);
      return lines.flatMap((line, index) => {
        if (isComment(line)) return [];
        if (/\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|TrustAllCerts)\b/i.test(line)) return [{ file, lineNumber: index + 1, line }];
        if (/badCertificateCallback/i.test(line) && /\breturn\s+true\b/i.test(lines.slice(index, index + 7).join(' '))) {
          return [{ file, lineNumber: index + 1, line }];
        }
        return [];
      });
    }),
  },
  {
    id: 'WEB-001', controlId: '2-15', severity: 'high',
    description: 'قد يُبنى استعلام SQL بدمج أو استيفاء مدخلات بدل المعاملات.',
    fix: 'استخدم معاملات الاستعلام أو ORM آمنًا ولا تدمج مدخل المستخدم.',
    applies: (context) => sourceHas(context, /\b(?:select|insert\s+into|update\s+\w+|delete\s+from)\b/i),
    find: (context) => context.sources.flatMap((file) => {
      const lines = file.content.split(/\r?\n/);
      const found: Match[] = [];
      const seen = new Set<number>();
      lines.forEach((line, index) => {
        if (isComment(line)) return;
        const window = lines.slice(index, index + 6).join(' ');
        if (!/\b(?:select|insert\s+into|update\s+\w+|delete\s+from)\b/i.test(window)
          || !/(?:\+\s*(?:req|request|params|query|body|input|user)\b|\$\{|\.format\s*\(|%s)/i.test(window)) return;
        const start = lines.slice(index, index + 6).findIndex((part) => /\b(?:select|insert\s+into|update\s+\w+|delete\s+from)\b/i.test(part));
        const lineNumber = index + Math.max(0, start) + 1;
        if (!seen.has(lineNumber)) {
          seen.add(lineNumber);
          found.push({ file, lineNumber, line: lines[lineNumber - 1] });
        }
      });
      return found;
    }),
  },
  {
    id: 'WEB-002', controlId: '2-15', severity: 'high',
    description: 'قد يُمرر إدخال مستخدم إلى sink يعرض الصفحة لـXSS.',
    fix: 'اهرب المخرجات حسب السياق وتجنب إدخال HTML غير موثوق مباشرة.',
    applies: hasSources,
    find: (context) => context.sources.flatMap((file) => lineMatchesWindow(file, /\b(?:innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|\|\s*safe\b|echo\s+\$_(?:GET|POST|REQUEST))/i, 3, 3)
      .filter((match) => /\b(?:request|req\.|params|query|body|userInput|form\.|getParameter|input)\b|\$_(?:GET|POST|REQUEST)/i.test(match.line))),
  },
  {
    id: 'WEB-003', controlId: '2-15', severity: 'high',
    description: 'قد يُمرر إدخال مستخدم إلى eval أو exec.',
    fix: 'تجنب التنفيذ الديناميكي واستخدم تحليلًا صريحًا وقائمة سماح.',
    applies: hasSources,
    find: (context) => context.sources.flatMap((file) => {
      const lines = file.content.split(/\r?\n/);
      return lines.flatMap((line, index) => {
        if (isComment(line) || !/\b(?:eval|exec)\s*\(/i.test(withoutStringLiterals(line))) return [];
        const nearby = lines.slice(Math.max(0, index - 6), Math.min(lines.length, index + 3)).join(' ');
        return /\b(?:request|req\.|params|query|body|userInput|form\.|getParameter|input)\b|\$_(?:GET|POST|REQUEST)/i.test(nearby)
          ? [{ file, lineNumber: index + 1, line }] : [];
      });
    }),
  },
  {
    id: 'WEB-004', controlId: '2-15', severity: 'medium',
    description: 'إعداد CORS يسمح بالوصول من أي مصدر.',
    fix: 'حدد قائمة المصادر المسموح بها ولا تستخدم * مع بيانات اعتماد.',
    applies: (context) => sourceHas(context, /\b(?:cors|access-control-allow-origin|allow_origins)\b/i),
    find: (context) => matches(context.files, /(?:origin\s*[:=]\s*["'`]\*["'`]|allow_origins\s*[:=]\s*\[\s*["'`]\*|access-control-allow-origin\s*[:=]\s*\*)/i),
  },
  {
    id: 'WEB-005', controlId: '2-15', severity: 'medium',
    description: 'وضع التصحيح مفعّل صراحة.',
    fix: 'عطّل debug في الإنتاج وافصل إعدادات التطوير عن النشر.',
    applies: (context) => webImplementation(context) || context.files.some((file) => /(?:AndroidManifest\.xml|(?:^|\/)\.env(?:\.|$))/i.test(file.path)),
    find: (context) => matches(context.files, /\b(?:debug\s*[:=]\s*True|app\.debug\s*=\s*true|android:debuggable\s*=\s*["']true["'])/i),
  },
  {
    id: 'WEB-006', controlId: '2-15', severity: 'medium',
    description: 'عُثر على نموذج HTML مع خادم دون ظهور حماية CSRF.',
    fix: 'أضف رمز CSRF متحققًا منه من الخادم أو حماية الإطار المكافئة.',
    applies: (context) => sourceHas(context, /<form\b/i) && webImplementation(context),
    find: (context) => context.files.some((file) => /\b(?:csrf|xsrf|_token|csrfmiddlewaretoken)\b/i.test(file.content))
      ? [] : matches(context.files, /<form\b/i),
  },
  {
    id: 'DATA-001', controlId: '2-7-2-10', severity: 'critical',
    description: 'عُثر على سر محتمل أو ملف بيئة فعلي ضمن الأرشيف.',
    fix: 'أزل السر من المصدر ودوّره واستثنِ ملف البيئة من المستودع.',
    applies: hasFiles,
    find: (context) => {
      const findings = matches(context.files, exposedSecret);
      findings.push(...matches(context.sources, /(?:^|[^A-Za-z0-9])[A-Za-z0-9_-]*(?:password|passwd|pwd|api[_-]?key|token|secret|private[_-]?key)\s*[:=]/i, isCredential));
      for (const file of context.files) {
        const name = file.path.split('/').at(-1) ?? '';
        if (!/^\.env(?:\.[a-z0-9_-]+)?$/i.test(name) || /\.(?:example|sample|template)$/i.test(name)) continue;
        const lineNumber = Math.max(1, file.content.split(/\r?\n/).findIndex((line) => line.trim() && !line.trim().startsWith('#')) + 1);
        findings.push({ file, lineNumber, line: file.content.split(/\r?\n/)[lineNumber - 1] ?? '.env' });
      }
      return findings;
    },
  },
  {
    id: 'DATA-002', controlId: '2-7-2-10', severity: 'high',
    description: 'قد تُكتب كلمة مرور أو token أو بيانات بطاقة في السجلات.',
    fix: 'احذف القيم الحساسة من السجلات ونقّح البيانات قبل تسجيلها.',
    applies: hasSources,
    find: (context) => matches(context.sources, /\b(?:console\.(?:log|info|debug)|print|logger\.(?:info|debug|warning|error))\s*\([^)]*\b(?:password|passwd|token|secret|card|credential)\b/i),
  },
  {
    id: 'DATA-003', controlId: '2-7-2-10', severity: 'medium',
    description: 'إعداد Android يسمح بنسخ احتياطي أو cleartext أو صلاحية حساسة.',
    fix: 'راجع الحاجة للإعدادات والصلاحيات وعطّل غير الضروري.',
    applies: (context) => context.files.some((file) => file.path.toLowerCase().endsWith('androidmanifest.xml')),
    find: (context) => matches(context.files.filter((file) => file.path.toLowerCase().endsWith('androidmanifest.xml')), /(?:allowBackup\s*=\s*["']true|usesCleartextTraffic\s*=\s*["']true|cleartextTrafficPermitted\s*=\s*["']true|uses-permission[^>]+(?:READ_SMS|READ_CALL_LOG|MANAGE_EXTERNAL_STORAGE|REQUEST_INSTALL_PACKAGES|READ_CONTACTS|ACCESS_FINE_LOCATION))/i),
  },
];

function scoreControl(controlId: ControlId, findings: ComplianceFinding[], context: ScanContext): ControlResult {
  const applicable = rules.filter((rule) => rule.controlId === controlId && rule.applies(context));
  const failed = new Set(findings.filter((finding) => finding.controlId === controlId).map((finding) => finding.ruleId));
  const hasDependencyManifest = controlId === '2-7-2-10' && context.files.some((file) =>
    ['package.json', 'requirements.txt', 'pubspec.yaml'].includes(file.path.split('/').at(-1)?.toLowerCase() ?? ''));
  const dependencyWeight = hasDependencyManifest ? weights.medium : 0;
  const applicableWeight = applicable.reduce((sum, rule) => sum + weights[rule.severity], dependencyWeight);
  const dependencyPassed = hasDependencyManifest && !failed.has('DEP-001') && !failed.has('DEP-002');
  const passed = applicable.filter((rule) => !failed.has(rule.id));
  const passedWeight = passed.reduce((sum, rule) => sum + weights[rule.severity], dependencyPassed ? dependencyWeight : 0);
  const score = applicableWeight ? Math.round((passedWeight / applicableWeight) * 100) : null;
  const applicableRules = applicable.length + (hasDependencyManifest ? 1 : 0);
  return {
    id: controlId, title: controlTitles[controlId], score,
    status: controlStatusForScore(score),
    passedWeight, applicableWeight, applicableRules, passedRules: passed.length + (dependencyPassed ? 1 : 0),
  };
}

export function controlStatusForScore(score: number | null): ControlResult['status'] {
  if (score === null) return 'not-assessed';
  if (score >= 80) return 'compliant';
  if (score >= 50) return 'partial';
  return 'noncompliant';
}

export function analyzeProjectFiles(files: ProjectSourceFile[], projectName: string, skippedFileCount = 0): ComplianceResult {
  const supportedFiles = files.filter((file) => isSupportedProjectPath(file.path));
  const skippedCount = skippedFileCount + files.length - supportedFiles.length;
  const sources = supportedFiles.filter((file) => /\.(?:js|jsx|ts|tsx|py|php|java|dart|html)$/i.test(file.path));
  const context: ScanContext = { files: supportedFiles, sources };
  const dependencyScan = analyzeDependencies(supportedFiles);
  const findings: ComplianceFinding[] = [];
  for (const rule of rules) {
    if (!rule.applies(context)) continue;
    for (const match of rule.find(context)) {
      findings.push({
        id: `${rule.id}-${findings.length + 1}`,
        controlId: rule.controlId,
        ruleId: rule.id,
        severity: rule.severity,
        filePath: match.file.path,
        lineNumber: match.lineNumber,
        snippet: rule.id === 'IAM-002' && !/(?:^|\/)\.env(?:\.|$)/i.test(match.file.path)
          ? (match.line.match(/([A-Za-z_][\w-]*)\s*[:=]/)?.[1] ?? 'بيانات اعتماد') + '=[محجوب]'
          : /^(?:IAM-00[26]|CRYPTO-002|DATA-00[12])$/.test(rule.id) || exposedSecret.test(match.line) || /(?:^|\/)\.env(?:\.|$)/i.test(match.file.path)
            ? '[حُجب المقتطف لحماية البيانات]' : redact(match.line),
        description: rule.description,
        fixSuggestion: rule.fix,
      });
    }
  }
  for (const finding of dependencyScan.findings) findings.push({ ...finding, id: `${finding.ruleId}-${findings.length + 1}` });
  for (const file of supportedFiles.filter((item) => item.path.split('/').at(-1)?.toLowerCase() === 'package.json')) {
    try {
      JSON.parse(file.content);
    } catch {
      findings.push({
        id: `DEP-002-${findings.length + 1}`,
        controlId: '2-7-2-10',
        ruleId: 'DEP-002',
        severity: 'medium',
        filePath: file.path,
        lineNumber: 1,
        snippet: 'package.json غير صالح',
        description: 'تعذر تحليل قائمة الحزم لأن ملف package.json ليس JSON صالحًا.',
        fixSuggestion: 'أصلح تنسيق JSON ثم أعد الفحص لمراجعة الإصدارات المباشرة.',
      });
    }
  }
  findings.sort((a, b) => weights[b.severity] - weights[a.severity] || a.filePath.localeCompare(b.filePath));
  const controls = (Object.keys(controlTitles) as ControlId[]).map((id) => scoreControl(id, findings, context));
  const assessed = controls.filter((control) => control.score !== null);
  const overallScore = assessed.length === 4 ? Math.round(assessed.reduce((sum, control) => sum + (control.score ?? 0), 0) / 4) : null;
  const overallLabel = overallScore === null ? 'غير كافٍ للتقييم' : overallScore >= 80 ? 'مؤشر جيد للمراجعة' : overallScore >= 50 ? 'يحتاج إلى تحسين' : 'مخاطر مرتفعة للمراجعة';
  return {
    projectName: projectName.trim() || 'مشروع غير مسمى',
    scannedAt: new Date().toISOString(),
    controls,
    overallScore,
    overallLabel,
    findings,
    scannedFileCount: supportedFiles.length,
    skippedFileCount: skippedCount,
    dependencyReview: dependencyScan.review,
    limitations: dependencyScan.review.malformedManifests
      ? [...limitations, 'تعذر فحص بعض ملفات package.json لأنها غير صالحة.']
      : limitations,
  };
}

export function severityWeight(severity: ComplianceSeverity): number {
  return weights[severity];
}
