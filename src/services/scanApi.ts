export interface ScanFinding {
  cwe: number;
  file: string | null;
  line: number | null;
  nca_control: string;
  reason_ar: string;
}

export interface SecretFinding {
  file: string | null;
  line: number | null;
  rule_id: string;
}

export interface ScanToolStatus {
  status: string;
  message: string;
}

export type ScanToolName = 'semgrep' | 'gitleaks';

export interface ScanApiResponse {
  status: string;
  fileCount: number;
  files?: string[];
  tools: Record<ScanToolName, ScanToolStatus>;
  linked_findings: ScanFinding[];
  secrets_findings: SecretFinding[];
  disclaimer_ar: string;
}

export const MAX_ZIP_BYTES = 50 * 1024 * 1024;

const ZIP_ERROR = 'اختر ملف ZIP فقط.';
const EMPTY_ERROR = 'ملف ZIP فارغ.';
const SIZE_ERROR = 'حجم الملف يتجاوز الحد الأقصى البالغ 50 ميغابايت.';
const NETWORK_ERROR = 'تعذر الاتصال بخادم تقصّي. تحقق من الاتصال وحاول مجددًا.';
const INVALID_ZIP_ERROR = 'تعذر قراءة ZIP أو أنه يحتوي بنية غير آمنة. تحقق من الملف وحاول مجددًا.';
const SERVER_ERROR = 'تعذر إكمال الفحص على الخادم حاليًا. حاول لاحقًا.';
const BUSY_ERROR = 'خادم الفحص مشغول حاليًا. حاول مجددًا بعد انتهاء أحد الفحوصات.';
const RATE_ERROR = 'تجاوزت الحد المسموح لطلبات الفحص. انتظر قليلًا ثم حاول مجددًا.';
const RESPONSE_ERROR = 'تعذر قراءة نتيجة الفحص من الخادم. حاول مجددًا.';
const RESPONSE_FIELDS = new Set([
  'status', 'fileCount', 'files', 'tools', 'linked_findings',
  'secrets_findings', 'disclaimer_ar',
]);

function validationError(file: File): string | null {
  if (!file.name.toLowerCase().endsWith('.zip')) return ZIP_ERROR;
  if (file.size === 0) return EMPTY_ERROR;
  if (file.size > MAX_ZIP_BYTES) return SIZE_ERROR;
  return null;
}

function httpErrorMessage(status: number): string {
  if (status === 429) return RATE_ERROR;
  if (status === 503) return BUSY_ERROR;
  if (status === 413) return SIZE_ERROR;
  if (status === 400 || status === 422) return INVALID_ZIP_ERROR;
  if (status >= 500) return SERVER_ERROR;
  return 'تعذر قبول طلب الفحص. تحقق من الملف وحاول مجددًا.';
}

function isLinkedFinding(value: unknown): value is ScanFinding {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const finding = value as Partial<ScanFinding>;
  return Object.keys(value).length === 5
    && typeof finding.cwe === 'number'
    && (finding.file === null || typeof finding.file === 'string')
    && (finding.line === null || typeof finding.line === 'number')
    && typeof finding.nca_control === 'string'
    && typeof finding.reason_ar === 'string';
}

function isSecretFinding(value: unknown): value is SecretFinding {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const finding = value as Partial<SecretFinding>;
  return Object.keys(value).length === 3
    && (finding.file === null || typeof finding.file === 'string')
    && (finding.line === null || typeof finding.line === 'number')
    && typeof finding.rule_id === 'string';
}

function isScanApiResponse(value: unknown): value is ScanApiResponse {
  if (!value || typeof value !== 'object') return false;
  const result = value as Partial<ScanApiResponse>;
  if (Object.keys(result).some((name) => !RESPONSE_FIELDS.has(name))) return false;
  const toolNames = result.tools && typeof result.tools === 'object'
    ? Object.keys(result.tools)
    : [];
  if (
    result.status !== 'ok'
    || typeof result.fileCount !== 'number'
    || !result.tools || typeof result.tools !== 'object'
    || toolNames.length !== 2
    || toolNames.some((name) => name !== 'semgrep' && name !== 'gitleaks')
    || !result.tools.semgrep || !result.tools.gitleaks
    || !Array.isArray(result.linked_findings)
    || !result.linked_findings.every(isLinkedFinding)
    || !Array.isArray(result.secrets_findings)
    || !result.secrets_findings.every(isSecretFinding)
    || typeof result.disclaimer_ar !== 'string'
    || 'other_findings' in result
  ) return false;
  return Object.values(result.tools).every((tool) =>
    Boolean(
      tool
      && Object.keys(tool).length === 2
      && typeof tool.status === 'string'
      && typeof tool.message === 'string',
    ),
  );
}

export async function uploadZipForScan(
  file: File,
  fetcher: typeof fetch = fetch,
): Promise<ScanApiResponse> {
  const error = validationError(file);
  if (error) throw new Error(error);

  const form = new FormData();
  form.append('file', file);
  let response: Response;
  try {
    response = await fetcher('/api/scan', { method: 'POST', body: form });
  } catch {
    throw new Error(NETWORK_ERROR);
  }
  if (!response.ok) throw new Error(httpErrorMessage(response.status));

  try {
    const result: unknown = await response.json();
    if (!isScanApiResponse(result)) throw new Error(RESPONSE_ERROR);
    return result;
  } catch {
    throw new Error(RESPONSE_ERROR);
  }
}
