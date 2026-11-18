import { describe, expect, it } from 'vitest';
import { detectFileSignature } from './fileSignature';

const knownFiles = [
  ['photo.jpg', 'jpg', [0xff, 0xd8, 0xff, 0x00], 'JPEG image', true],
  ['photo.png', 'png', [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 'PNG image', true],
  ['animation.gif', 'gif', [0x47, 0x49, 0x46, 0x38], 'GIF image', true],
  ['photo.webp', 'webp', [0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x45, 0x42, 0x50], 'WebP image', true],
  ['photo.tif', 'tif', [0x49, 0x49, 0x2a, 0], 'TIFF image', true],
  ['photo.tiff', 'tiff', [0x4d, 0x4d, 0, 0x2a], 'TIFF image', true],
  ['report.pdf', 'pdf', [0x25, 0x50, 0x44, 0x46], 'PDF document', true],
  ['archive.docx', 'docx', [0x50, 0x4b, 0x03, 0x04], 'ZIP archive', true],
  ['tool.exe', 'exe', [0x4d, 0x5a], 'Windows executable', true],
] as const;

describe('file signature detection', () => {
  it.each(knownFiles)('recognizes %s from its leading bytes', async (_name, extension, bytes, detectedType, extensionMatch) => {
    await expect(detectFileSignature(new Blob([new Uint8Array(bytes)]), extension)).resolves.toEqual({
      detectedType,
      extensionMatch,
    });
  });

  it('identifies a signature/extension mismatch rather than trusting the filename', async () => {
    await expect(detectFileSignature(new Blob([new Uint8Array([0x25, 0x50, 0x44, 0x46])]), 'jpg')).resolves.toEqual({
      detectedType: 'PDF document',
      extensionMatch: false,
    });
  });

  it.each([
    ['empty', []],
    ['truncated JPEG', [0xff, 0xd8]],
    ['invalid RIFF WebP', [0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x4e, 0x4f, 0x50, 0x45]],
    ['unknown bytes', [0, 1, 2, 3, 4, 5]],
  ])('does not infer a type from %s content', async (_label, bytes) => {
    await expect(detectFileSignature(new Blob([new Uint8Array(bytes)]), 'bin')).resolves.toEqual({
      detectedType: null,
      extensionMatch: null,
    });
  });
});
