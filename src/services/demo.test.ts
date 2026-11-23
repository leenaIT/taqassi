import { readFile } from 'node:fs/promises';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { extractImageMetadata } from './forensics/imageMetadata';
import { createDemoFiles } from './demo';
import { imageMetadataFields } from '../utils/imageMetadataDisplay';

describe('image metadata demo sample', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('loads the provided JPEG bytes and extracts its real EXIF metadata', async () => {
    const sourceBytes = await readFile(new URL('../assets/TAQASSI_Demo_Landscape_EXIF.jpg', import.meta.url));
    vi.stubGlobal('fetch', vi.fn(async () => new Response(sourceBytes, {
      headers: { 'Content-Type': 'image/jpeg' },
    })));

    const files = await createDemoFiles();
    const [image, log, code] = files;
    const imageBytes = Buffer.from(await image.arrayBuffer());

    expect(image.name).toBe('TAQASSI_Demo_Landscape_EXIF.jpg');
    expect(image.type).toBe('image/jpeg');
    expect(Buffer.compare(imageBytes, sourceBytes)).toBe(0);
    expect(log.name).toBe('web-attack-scenario.log');
    expect(code.name).toBe('vulnerable-project-sample.zip');

    const metadata = await extractImageMetadata(image);
    expect(metadata).toMatchObject({
      cameraMake: 'Canon',
      cameraModel: 'EOS R6',
      software: 'TAQASSI Demo - Synthetic EXIF',
      dateTimeOriginal: '2026:11:20 17:35:20',
      imageWidth: 1536,
      imageHeight: 1024,
      gpsLatitude: '24.713600',
      gpsLongitude: '46.675300',
    });
    expect(imageMetadataFields(metadata ?? {}, true)).toEqual(expect.arrayContaining([
      expect.objectContaining({ key: 'dateTimeOriginal', value: '2026/11/20 17:35:20' }),
      expect.objectContaining({ key: 'imageDimensions', value: '1536 × 1024 px' }),
      expect.objectContaining({ key: 'gpsLatitude', value: '24.713600' }),
      expect.objectContaining({ key: 'gpsLongitude', value: '46.675300' }),
    ]));
  });
});
