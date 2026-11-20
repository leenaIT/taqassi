import JSZip from 'jszip';
import type { ProjectSourceFile } from './types';

export const MAX_ZIP_BYTES = 50 * 1024 * 1024;
const MAX_ENTRIES = 5000;
const MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024;
const MAX_SOURCE_FILE_BYTES = 1024 * 1024;
const SOURCE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.py', '.php', '.java', '.dart', '.html']);
const CONFIG_NAMES = new Set(['package.json', 'requirements.txt', 'pubspec.yaml', 'androidmanifest.xml']);
const EXCLUDED_PARTS = new Set(['node_modules', 'vendor', '.git', 'dist', 'build', '.dart_tool', '.gradle']);
type EntryWithSize = { _data?: { uncompressedSize?: number } };
type StreamableEntry = JSZip.JSZipObject & {
  internalStream(type: 'uint8array'): JSZip.JSZipStreamHelper<Uint8Array>;
};
function uncompressedSize(entry: JSZip.JSZipObject): number {
  return (entry as JSZip.JSZipObject & EntryWithSize)._data?.uncompressedSize ?? 0;
}

function normalizedPath(path: string): string {
  return path.replace(/\\/g, '/').replace(/^\.\/+/, '');
}

export function isSupportedProjectPath(input: string): boolean {
  const path = normalizedPath(input);
  if (!path || path.startsWith('/') || path.split('/').some((part) => part === '..')) return false;
  if (path.split('/').some((part) => EXCLUDED_PARTS.has(part.toLowerCase()))) return false;
  const name = path.split('/').at(-1)?.toLowerCase() ?? '';
  if (name === '.env' || /^\.env\.(?!example$|sample$|template$)[a-z0-9_-]+$/i.test(name)) return true;
  return CONFIG_NAMES.has(name) || SOURCE_EXTENSIONS.has(name.slice(name.lastIndexOf('.')));
}

export async function extractProjectArchive(
  data: ArrayBuffer,
  onProgress: (percent: number, message: string) => void = () => undefined,
): Promise<{ files: ProjectSourceFile[]; skippedFileCount: number }> {
  if (data.byteLength === 0) throw new Error('ملف ZIP فارغ.');
  if (data.byteLength > MAX_ZIP_BYTES) throw new Error('حجم ZIP يتجاوز الحد المسموح 50 ميغابايت.');
  let zip: JSZip;
  try {
    // JSZip's bulk CRC check inflates all entries before limits can be applied.
    zip = await JSZip.loadAsync(data, { createFolders: false });
  } catch {
    throw new Error('تعذر قراءة الملف. تأكد أنه ZIP صالح وغير تالف.');
  }
  const allEntries = Object.values(zip.files);
  if (allEntries.length > MAX_ENTRIES) throw new Error('الأرشيف يحتوي عددًا كبيرًا من الملفات.');
  const entries = allEntries.filter((entry) => !entry.dir);
  if (!entries.length) throw new Error('الأرشيف لا يحتوي ملفات.');
  if (allEntries.some((entry) => {
    const original = normalizedPath(entry.unsafeOriginalName ?? entry.name);
    return /^(?:\/|[a-z]:)/i.test(original) || original.split('/').some((part) => part === '..');
  })) throw new Error('الأرشيف يحتوي مسارًا غير آمن.');
  const supported = entries.filter((entry) => isSupportedProjectPath(entry.unsafeOriginalName ?? entry.name));
  let totalSize = 0;
  for (const entry of supported) {
    const size = uncompressedSize(entry);
    if (size > MAX_SOURCE_FILE_BYTES) continue;
    totalSize += size;
    if (totalSize > MAX_UNCOMPRESSED_BYTES) throw new Error('الحجم المفكوك للأرشيف يتجاوز الحد المسموح.');
  }
  if (!supported.length) throw new Error('لم يُعثر على ملفات مصدر أو إعدادات مدعومة.');
  const files: ProjectSourceFile[] = [];
  let skippedFileCount = entries.length - supported.length;
  for (let index = 0; index < supported.length; index += 1) {
    const entry = supported[index];
    const size = uncompressedSize(entry);
    if (size > MAX_SOURCE_FILE_BYTES) {
      skippedFileCount += 1;
    } else {
      const content = await readText(entry);
      if (isBinaryLike(content)) {
        skippedFileCount += 1;
      } else if (!content.trim()) {
        skippedFileCount += 1;
      } else {
        files.push({ path: normalizedPath(entry.unsafeOriginalName ?? entry.name), content });
      }
    }
    onProgress(Math.round(((index + 1) / supported.length) * 80), 'قراءة ملفات المشروع داخل المتصفح');
  }
  if (!files.length) throw new Error('لا توجد ملفات مدعومة ضمن الحد المسموح لحجم الملف.');
  return { files, skippedFileCount };
}

function readText(entry: JSZip.JSZipObject): Promise<string> {
  return new Promise((resolve, reject) => {
    const stream = (entry as StreamableEntry).internalStream('uint8array');
    const decoder = new TextDecoder();
    let size = 0;
    let text = '';
    stream.on('data', (chunk) => {
      size += chunk.byteLength;
      if (size > MAX_SOURCE_FILE_BYTES || size > uncompressedSize(entry)) {
        stream.pause();
        reject(new Error('حجم ملف داخل الأرشيف غير صالح.'));
        return;
      }
      text += decoder.decode(chunk, { stream: true });
    }).on('error', () => reject(new Error('تعذر فك ملف داخل الأرشيف.'))).on('end', () => {
      resolve(text + decoder.decode());
    }).resume();
  });
}

function isBinaryLike(content: string): boolean {
  if (content.includes('\u0000') || content.startsWith('%PDF-') || content.startsWith('PK\u0003\u0004')
    || (content.startsWith('MZ') && content.charCodeAt(2) < 32)) return true;
  const controls = [...content].filter((character) => {
    const code = character.charCodeAt(0);
    return code < 9 || (code > 13 && code < 32);
  }).length;
  return content.length > 0 && controls / content.length > 0.01;
}
