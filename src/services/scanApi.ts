export interface ScanFinding {
  tool: string;
  rule_id: string;
  cwe: number | null;
  file: string | null;
  line: number | null;
  message: string;
  nca_control?: string;
  reason_ar?: string;
}

export interface ScanToolStatus {
  status: string;
  message: string;
}

export interface ScanApiResponse {
  status: string;
  fileCount: number;
  files?: string[];
  tools: Record<string, ScanToolStatus>;
  linked_findings: ScanFinding[];
  other_findings: ScanFinding[];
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

function isScanApiResponse(value: unknown): value is ScanApiResponse {
  if (!value || typeof value !== 'object') return false;
  const result = value as Partial<ScanApiResponse>;
  if (
    result.status !== 'ok'
    || typeof result.fileCount !== 'number'
    || !result.tools || typeof result.tools !== 'object'
    || !Array.isArray(result.linked_findings)
    || !Array.isArray(result.other_findings)
    || typeof result.disclaimer_ar !== 'string'
  ) return false;
  return Object.values(result.tools).every((tool) =>
    Boolean(tool && typeof tool.status === 'string' && typeof tool.message === 'string'),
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
