import JSZip from 'jszip';
import { describe, expect, it } from 'vitest';
import { extractProjectArchive, isSupportedProjectPath } from './archive';

describe('ZIP extraction boundaries', () => {
  it('extracts supported source and configuration while skipping unsupported and example env files', async () => {
    const zip = new JSZip();
    zip.file('src/app.ts', 'export const ok = true;');
    zip.file('package.json', '{"name":"sample"}');
    zip.file('README.md', 'Documentation only');
    zip.file('.env.example', 'TOKEN=placeholder');
    const archive = await zip.generateAsync({ type: 'arraybuffer' });
    const result = await extractProjectArchive(archive);
    expect(result.files.map((file) => file.path).sort()).toEqual(['package.json', 'src/app.ts']);
    expect(result.skippedFileCount).toBe(2);
  });

  it('rejects malformed and empty archives, and only-unsupported ZIP content', async () => {
    await expect(extractProjectArchive(new ArrayBuffer(0))).rejects.toThrow('فارغ');
    await expect(extractProjectArchive(new TextEncoder().encode('not a ZIP').buffer)).rejects.toThrow('ZIP صالح');
    await expect(extractProjectArchive(await new JSZip().generateAsync({ type: 'arraybuffer' }))).rejects.toThrow('لا يحتوي');
    const zip = new JSZip();
    zip.file('README.md', 'docs');
    await expect(extractProjectArchive(await zip.generateAsync({ type: 'arraybuffer' }))).rejects.toThrow('لم يُعثر');
  });

  it('skips empty and binary content even when the extension claims to be source code', async () => {
    const zip = new JSZip();
    zip.file('src/empty.js', '');
    zip.file('src/mismatch.py', '%PDF-1.7\u0000binary');
    const archive = await zip.generateAsync({ type: 'arraybuffer' });
    await expect(extractProjectArchive(archive)).rejects.toThrow('لا توجد ملفات مدعومة');
  });

  it('rejects a zip-slip path and flags unsupported extensions', async () => {
    expect(isSupportedProjectPath('../outside.py')).toBe(false);
    expect(isSupportedProjectPath('assets/binary.exe')).toBe(false);
    const zip = new JSZip();
    zip.file('../outside.py', 'print("no")');
    const archive = await zip.generateAsync({ type: 'arraybuffer' });
    await expect(extractProjectArchive(archive)).rejects.toThrow();
  });
});
