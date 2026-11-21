import { describe, expect, it, vi } from 'vitest';
import { MAX_ZIP_BYTES, uploadZipForScan, type ScanApiResponse } from '../services/scanApi';

const apiResult: ScanApiResponse = {
  status: 'ok',
  fileCount: 0,
  tools: {
    semgrep: { status: 'ok', message: '' },
    gitleaks: { status: 'ok', message: '' },
  },
  linked_findings: [],
  secrets_findings: [],
  disclaimer_ar: 'تنويه.',
};

function zipFile(name = 'project.zip') {
  return new File(['zip-bytes'], name, { type: 'application/zip' });
}

describe('compliance scan upload', () => {
  it('posts the ZIP as multipart data to the relative API path', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(JSON.stringify(apiResult), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    }));

    await uploadZipForScan(zipFile(), fetcher as typeof fetch);

    expect(fetcher).toHaveBeenCalledWith('/api/scan', {
      method: 'POST',
      body: expect.any(FormData),
    });
    const body = fetcher.mock.calls[0][1]?.body as FormData;
    expect(body.get('file')).toBeInstanceOf(File);
    expect((body.get('file') as File).name).toBe('project.zip');
  });

  it('rejects non-ZIP, empty, and oversized files before requesting the API', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response('{}'));
    await expect(uploadZipForScan(zipFile('project.tar'), fetcher as typeof fetch)).rejects.toThrow('اختر ملف ZIP فقط.');
    await expect(uploadZipForScan(new File([], 'empty.zip'), fetcher as typeof fetch)).rejects.toThrow('ملف ZIP فارغ.');
    const oversized = zipFile('large.zip');
    Object.defineProperty(oversized, 'size', { value: MAX_ZIP_BYTES + 1 });
    await expect(uploadZipForScan(oversized, fetcher as typeof fetch)).rejects.toThrow('50 ميغابايت');
    expect(fetcher).not.toHaveBeenCalled();
  });

  it.each([
    [413, 'حجم الملف يتجاوز الحد الأقصى البالغ 50 ميغابايت.'],
    [400, 'تعذر قراءة ZIP أو أنه يحتوي بنية غير آمنة. تحقق من الملف وحاول مجددًا.'],
    [422, 'تعذر قراءة ZIP أو أنه يحتوي بنية غير آمنة. تحقق من الملف وحاول مجددًا.'],
    [500, 'تعذر إكمال الفحص على الخادم حاليًا. حاول لاحقًا.'],
    [503, 'خادم الفحص مشغول حاليًا. حاول مجددًا بعد انتهاء أحد الفحوصات.'],
    [429, 'تجاوزت الحد المسموح لطلبات الفحص. انتظر قليلًا ثم حاول مجددًا.'],
  ])('shows an Arabic error for HTTP %i', async (status, expected) => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status }));
    await expect(uploadZipForScan(zipFile(), fetcher as typeof fetch)).rejects.toThrow(expected);
  });

  it('shows an Arabic network error when the API cannot be reached', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => { throw new TypeError('Network error'); });
    await expect(uploadZipForScan(zipFile(), fetcher as typeof fetch)).rejects.toThrow(
      'تعذر الاتصال بخادم تقصّي. تحقق من الاتصال وحاول مجددًا.',
    );
  });
});
