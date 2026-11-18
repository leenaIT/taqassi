import { describe, expect, it } from 'vitest';
import { extractImageMetadata } from './imageMetadata';

function makeTiff(): Uint8Array {
  const bytes = new Uint8Array(44);
  const view = new DataView(bytes.buffer);
  bytes.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0, 0, 0]);
  view.setUint16(8, 2, true);
  view.setUint16(10, 0x010f, true);
  view.setUint16(12, 2, true);
  view.setUint32(14, 6, true);
  view.setUint32(18, 38, true);
  view.setUint16(22, 0x0100, true);
  view.setUint16(24, 4, true);
  view.setUint32(26, 1, true);
  view.setUint32(30, 640, true);
  view.setUint32(34, 0, true);
  bytes.set([67, 97, 110, 111, 110, 0], 38);
  return bytes;
}

function makeBigEndianTiff(): Uint8Array {
  const bytes = new Uint8Array(44);
  const view = new DataView(bytes.buffer);
  bytes.set([0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8]);
  view.setUint16(8, 2, false);
  view.setUint16(10, 0x010f, false);
  view.setUint16(12, 2, false);
  view.setUint32(14, 6, false);
  view.setUint32(18, 38, false);
  view.setUint16(22, 0x0100, false);
  view.setUint16(24, 4, false);
  view.setUint32(26, 1, false);
  view.setUint32(30, 640, false);
  view.setUint32(34, 0, false);
  bytes.set([67, 97, 110, 111, 110, 0], 38);
  return bytes;
}

function makeJpegWithExif(tiff: Uint8Array): Uint8Array {
  const bytes = new Uint8Array(tiff.length + 14);
  const view = new DataView(bytes.buffer);
  bytes.set([0xff, 0xd8, 0xff, 0xe1]);
  view.setUint16(4, tiff.length + 8, false);
  bytes.set([69, 120, 105, 102, 0, 0], 6);
  bytes.set(tiff, 12);
  bytes.set([0xff, 0xd9], tiff.length + 12);
  return bytes;
}

function makePngWithExif(tiff: Uint8Array): Uint8Array {
  const bytes = new Uint8Array(8 + 12 + tiff.length + 12);
  const view = new DataView(bytes.buffer);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  view.setUint32(8, tiff.length, false);
  bytes.set([101, 88, 73, 102], 12);
  bytes.set(tiff, 16);
  bytes.set([73, 69, 78, 68], 16 + tiff.length + 4);
  return bytes;
}

function makeWebpWithExif(tiff: Uint8Array): Uint8Array {
  const bytes = new Uint8Array(20 + tiff.length + (tiff.length % 2));
  const view = new DataView(bytes.buffer);
  bytes.set([82, 73, 70, 70]);
  view.setUint32(4, bytes.length - 8, true);
  bytes.set([87, 69, 66, 80, 69, 88, 73, 70], 8);
  view.setUint32(16, tiff.length, true);
  bytes.set(tiff, 20);
  return bytes;
}

function blobFromBytes(bytes: Uint8Array): Blob {
  return new Blob([bytes.slice().buffer as ArrayBuffer]);
}

function makeTiffWithLatitude(degrees: number): Uint8Array {
  const bytes = new Uint8Array(80);
  const view = new DataView(bytes.buffer);
  bytes.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0, 0, 0]);
  view.setUint16(8, 1, true);
  view.setUint16(10, 0x8825, true);
  view.setUint16(12, 4, true);
  view.setUint32(14, 1, true);
  view.setUint32(18, 26, true);
  view.setUint32(22, 0, true);
  view.setUint16(26, 2, true);
  view.setUint16(28, 1, true);
  view.setUint16(30, 2, true);
  view.setUint32(32, 2, true);
  view.setUint16(36, 0x004e, true);
  view.setUint16(40, 2, true);
  view.setUint16(42, 5, true);
  view.setUint32(44, 3, true);
  view.setUint32(48, 56, true);
  view.setUint32(52, 0, true);
  view.setUint32(56, degrees, true);
  view.setUint32(60, 1, true);
  view.setUint32(64, 30, true);
  view.setUint32(68, 1, true);
  view.setUint32(72, 0, true);
  view.setUint32(76, 1, true);
  return bytes;
}

describe('EXIF metadata parsing', () => {
  it('extracts camera make and image width from valid TIFF data', async () => {
    await expect(extractImageMetadata(blobFromBytes(makeTiff()))).resolves.toEqual({
      cameraMake: 'Canon',
      imageWidth: 640,
    });
  });

  it('parses big-endian TIFF metadata', async () => {
    await expect(extractImageMetadata(blobFromBytes(makeBigEndianTiff()))).resolves.toEqual({
      cameraMake: 'Canon',
      imageWidth: 640,
    });
  });

  it('extracts the same supported fields from JPEG, PNG, and WebP EXIF containers', async () => {
    const tiff = makeTiff();
    await expect(extractImageMetadata(blobFromBytes(makeJpegWithExif(tiff)))).resolves.toEqual({
      cameraMake: 'Canon',
      imageWidth: 640,
    });
    await expect(extractImageMetadata(blobFromBytes(makePngWithExif(tiff)))).resolves.toEqual({
      cameraMake: 'Canon',
      imageWidth: 640,
    });
    await expect(extractImageMetadata(blobFromBytes(makeWebpWithExif(tiff)))).resolves.toEqual({
      cameraMake: 'Canon',
      imageWidth: 640,
    });
  });

  it.each([
    ['empty content', []],
    ['truncated JPEG segment', [0xff, 0xd8, 0xff, 0xe1, 0xff, 0xff]],
    ['truncated TIFF header', [0x49, 0x49, 0x2a, 0]],
    ['unsupported random bytes', [1, 2, 3, 4, 5, 6]],
  ])('returns no metadata for %s without throwing', async (_label, bytes) => {
    await expect(extractImageMetadata(new Blob([new Uint8Array(bytes)]))).resolves.toBeNull();
  });

  it('rejects TIFF directories whose offsets point outside the file', async () => {
    const malformed = new Uint8Array([0x49, 0x49, 0x2a, 0, 0xf0, 0xff, 0xff, 0x7f]);
    await expect(extractImageMetadata(new Blob([malformed]))).resolves.toBeNull();
  });

  it('keeps valid GPS coordinates but discards impossible latitude values', async () => {
    await expect(extractImageMetadata(blobFromBytes(makeTiffWithLatitude(37)))).resolves.toMatchObject({
      gpsLatitude: '37.500000',
    });
    const invalid = await extractImageMetadata(blobFromBytes(makeTiffWithLatitude(999)));
    expect(invalid?.gpsLatitude).toBeUndefined();
  });

  it('ignores minutes outside the valid GPS coordinate range', async () => {
    const malformed = makeTiffWithLatitude(90);
    new DataView(malformed.buffer).setUint32(64, 60, true);
    const metadata = await extractImageMetadata(blobFromBytes(malformed));
    expect(metadata?.gpsLatitude).toBeUndefined();
  });
});
