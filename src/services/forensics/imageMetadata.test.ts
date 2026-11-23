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

function writeIfdEntry(view: DataView, offset: number, tag: number, type: number, count: number, value: number) {
  view.setUint16(offset, tag, true);
  view.setUint16(offset + 2, type, true);
  view.setUint32(offset + 4, count, true);
  view.setUint32(offset + 8, value, true);
}

function makeDetailedTiff(): Uint8Array {
  const bytes = new Uint8Array(312);
  const view = new DataView(bytes.buffer);
  bytes.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0, 0, 0]);
  view.setUint16(8, 6, true);
  writeIfdEntry(view, 10, 0x010f, 2, 6, 210);
  writeIfdEntry(view, 22, 0x0110, 2, 8, 216);
  writeIfdEntry(view, 34, 0x0100, 4, 1, 1920);
  writeIfdEntry(view, 46, 0x0101, 4, 1, 1080);
  writeIfdEntry(view, 58, 0x8769, 4, 1, 90);
  writeIfdEntry(view, 70, 0x8825, 4, 1, 150);

  view.setUint16(90, 4, true);
  writeIfdEntry(view, 92, 0x9003, 2, 20, 224);
  writeIfdEntry(view, 104, 0x8827, 3, 1, 200);
  view.setUint16(112, 200, true);
  writeIfdEntry(view, 116, 0x829d, 5, 1, 248);
  writeIfdEntry(view, 128, 0x829a, 5, 1, 256);

  view.setUint16(150, 4, true);
  writeIfdEntry(view, 152, 0x0001, 2, 2, 0);
  view.setUint16(160, 0x004e, true);
  writeIfdEntry(view, 164, 0x0002, 5, 3, 264);
  writeIfdEntry(view, 176, 0x0003, 2, 2, 0);
  view.setUint16(184, 0x0057, true);
  writeIfdEntry(view, 188, 0x0004, 5, 3, 288);

  bytes.set([67, 97, 110, 111, 110, 0], 210);
  bytes.set([77, 111, 100, 101, 108, 45, 88, 0], 216);
  bytes.set(new TextEncoder().encode('2026:11:23 12:00:00\0'), 224);

  const writeRational = (offset: number, numerator: number, denominator: number) => {
    view.setUint32(offset, numerator, true);
    view.setUint32(offset + 4, denominator, true);
  };
  writeRational(248, 28, 10);
  writeRational(256, 1, 250);
  [[37, 1], [30, 1], [0, 1]].forEach(([numerator, denominator], index) => {
    writeRational(264 + index * 8, numerator, denominator);
  });
  [[122, 1], [15, 1], [0, 1]].forEach(([numerator, denominator], index) => {
    writeRational(288 + index * 8, numerator, denominator);
  });
  return bytes;
}

function makeTiffWithDimensions(width: number, height: number): Uint8Array {
  const bytes = new Uint8Array(38);
  const view = new DataView(bytes.buffer);
  bytes.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0, 0, 0]);
  view.setUint16(8, 2, true);
  writeIfdEntry(view, 10, 0x0100, 4, 1, width);
  writeIfdEntry(view, 22, 0x0101, 4, 1, height);
  return bytes;
}

function makeJpegWithDimensions(width: number, height: number): Uint8Array {
  const bytes = new Uint8Array(23);
  const view = new DataView(bytes.buffer);
  bytes.set([0xff, 0xd8, 0xff, 0xc0]);
  view.setUint16(4, 17, false);
  bytes[6] = 8;
  view.setUint16(7, height, false);
  view.setUint16(9, width, false);
  bytes[11] = 3;
  bytes.set([1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1], 12);
  bytes.set([0xff, 0xd9], 21);
  return bytes;
}

function makePngWithDimensions(width: number, height: number): Uint8Array {
  const bytes = new Uint8Array(45);
  const view = new DataView(bytes.buffer);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  view.setUint32(8, 13, false);
  bytes.set([73, 72, 68, 82], 12);
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  bytes.set([73, 69, 78, 68], 37);
  return bytes;
}

function makeWebpWithDimensions(chunkType: 'VP8X' | 'VP8 ' | 'VP8L', width: number, height: number): Uint8Array {
  const chunkLength = chunkType === 'VP8X' ? 10 : chunkType === 'VP8 ' ? 10 : 5;
  const bytes = new Uint8Array(12 + 8 + chunkLength + (chunkLength % 2));
  const view = new DataView(bytes.buffer);
  bytes.set([82, 73, 70, 70]);
  view.setUint32(4, bytes.length - 8, true);
  bytes.set([87, 69, 66, 80, ...Array.from(chunkType, (char) => char.charCodeAt(0))], 8);
  view.setUint32(16, chunkLength, true);
  const dataOffset = 20;

  if (chunkType === 'VP8X') {
    [width - 1, height - 1].forEach((dimension, index) => {
      const offset = dataOffset + 4 + index * 3;
      view.setUint8(offset, dimension & 0xff);
      view.setUint8(offset + 1, (dimension >> 8) & 0xff);
      view.setUint8(offset + 2, (dimension >> 16) & 0xff);
    });
  } else if (chunkType === 'VP8 ') {
    bytes.set([0, 0, 0, 0x9d, 0x01, 0x2a], dataOffset);
    view.setUint16(dataOffset + 6, width, true);
    view.setUint16(dataOffset + 8, height, true);
  } else {
    const widthMinusOne = width - 1;
    const heightMinusOne = height - 1;
    bytes[dataOffset] = 0x2f;
    bytes[dataOffset + 1] = widthMinusOne & 0xff;
    bytes[dataOffset + 2] = ((widthMinusOne >> 8) & 0x3f) | ((heightMinusOne & 0x03) << 6);
    bytes[dataOffset + 3] = (heightMinusOne >> 2) & 0xff;
    bytes[dataOffset + 4] = (heightMinusOne >> 10) & 0x0f;
  }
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

  it('extracts dimensions from supported image headers even when EXIF is absent', async () => {
    const expected = { imageWidth: 640, imageHeight: 480 };
    await expect(extractImageMetadata(blobFromBytes(makeJpegWithDimensions(640, 480)))).resolves.toEqual(expected);
    await expect(extractImageMetadata(blobFromBytes(makePngWithDimensions(640, 480)))).resolves.toEqual(expected);
    await expect(extractImageMetadata(blobFromBytes(makeWebpWithDimensions('VP8X', 640, 480)))).resolves.toEqual(expected);
    await expect(extractImageMetadata(blobFromBytes(makeWebpWithDimensions('VP8 ', 640, 480)))).resolves.toEqual(expected);
    await expect(extractImageMetadata(blobFromBytes(makeWebpWithDimensions('VP8L', 640, 480)))).resolves.toEqual(expected);
    await expect(extractImageMetadata(blobFromBytes(makeTiffWithDimensions(640, 480)))).resolves.toEqual(expected);
  });

  it('extracts camera settings and valid latitude and longitude from EXIF', async () => {
    const expected = {
      cameraMake: 'Canon',
      cameraModel: 'Model-X',
      imageWidth: 1920,
      imageHeight: 1080,
      dateTimeOriginal: '2026:11:23 12:00:00',
      iso: 200,
      aperture: 'f/2.8',
      exposureTime: '1/250 s',
      gpsLatitude: '37.500000',
      gpsLongitude: '-122.250000',
    };
    const tiff = makeDetailedTiff();
    for (const image of [
      tiff,
      makeJpegWithExif(tiff),
      makePngWithExif(tiff),
      makeWebpWithExif(tiff),
    ]) {
      await expect(extractImageMetadata(blobFromBytes(image))).resolves.toMatchObject(expected);
    }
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
