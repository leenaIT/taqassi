function readAscii(view: DataView, offset: number, length: number) {
  return String.fromCharCode(...Array.from({ length }, (_, index) => view.getUint8(offset + index)));
}

function parseTiff(view: DataView, tiffOffset: number): Record<string, unknown> | null {
  if (tiffOffset + 8 > view.byteLength) return null;
  const byteOrder = readAscii(view, tiffOffset, 2);
  if (byteOrder !== 'II' && byteOrder !== 'MM') return null;
  const little = byteOrder === 'II';
  const u16 = (offset: number) => view.getUint16(offset, little);
  const u32 = (offset: number) => view.getUint32(offset, little);
  if (u16(tiffOffset + 2) !== 42) return null;
  const ifdOffset = tiffOffset + u32(tiffOffset + 4);
  if (ifdOffset + 2 > view.byteLength) return null;
  const fieldSize: Record<number, number> = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1 };
  const result: Record<string, unknown> = {};
  function entriesAt(offset: number) {
    if (offset < 0 || offset + 2 > view.byteLength) return [];
    const count = Math.min(u16(offset), 512);
    const entries: number[] = [];
    for (let index = 0; index < count; index += 1) {
      const entry = offset + 2 + index * 12;
      if (entry + 12 > view.byteLength) break;
      entries.push(entry);
    }
    return entries;
  }
  function entryDataOffset(entry: number, type: number, count: number) {
    const size = fieldSize[type];
    if (!size || count < 1 || count > 4096) return null;
    const length = size * count;
    const offset = length <= 4 ? entry + 8 : tiffOffset + u32(entry + 8);
    return offset + length <= view.byteLength ? offset : null;
  }
  function textValue(entry: number | undefined) {
    if (entry === undefined) return null;
    const type = u16(entry + 2);
    const count = u32(entry + 4);
    if (type !== 2 && type !== 7) return null;
    const offset = entryDataOffset(entry, type, count);
    if (offset === null) return null;
    const value = readAscii(view, offset, count).replace(/\0+$/, '').trim();
    return value || null;
  }
  function numericValues(entry: number | undefined) {
    if (entry === undefined) return null;
    const type = u16(entry + 2);
    const count = u32(entry + 4);
    const offset = entryDataOffset(entry, type, count);
    if (offset === null) return null;
    const values: number[] = [];
    for (let index = 0; index < count; index += 1) {
      if (type === 1 || type === 7) values.push(view.getUint8(offset + index));
      else if (type === 3) values.push(u16(offset + index * 2));
      else if (type === 4) values.push(u32(offset + index * 4));
      else if (type === 5) {
        const numerator = u32(offset + index * 8);
        const denominator = u32(offset + index * 8 + 4);
        if (!denominator) return null;
        values.push(numerator / denominator);
      } else return null;
    }
    return values;
  }
  function firstNumber(entry: number | undefined) {
    return entry === undefined ? undefined : numericValues(entry)?.[0];
  }
  function findEntry(entries: number[], tag: number) {
    return entries.find((entry) => u16(entry) === tag);
  }
  function addTextFields(entries: number[], names: Record<number, string>) {
    for (const entry of entries) {
      const key = names[u16(entry)];
      if (!key) continue;
      const value = textValue(entry);
      if (value) result[key] = value;
    }
  }
  function decimalCoordinate(
    values: number[] | null,
    reference: string | null,
    maxDegrees: number,
    positiveReference: string,
    negativeReference: string,
  ) {
    if (!values || values.length < 3) return null;
    const [degrees, minutes, seconds] = values;
    if (
      !Number.isFinite(degrees) || !Number.isFinite(minutes) || !Number.isFinite(seconds)
      || degrees < 0 || degrees > maxDegrees || minutes < 0 || minutes >= 60 || seconds < 0 || seconds >= 60
      || (reference !== positiveReference && reference !== negativeReference)
      || (degrees === maxDegrees && (minutes !== 0 || seconds !== 0))
    ) return null;
    const decimal = degrees + minutes / 60 + seconds / 3600;
    return (reference === negativeReference ? -decimal : decimal).toFixed(6);
  }

  const primaryEntries = entriesAt(ifdOffset);
  addTextFields(primaryEntries, {
    0x010f: 'cameraMake',
    0x0110: 'cameraModel',
    0x0131: 'software',
    0x0132: 'dateTime',
  });
  const imageWidth = firstNumber(findEntry(primaryEntries, 0x0100));
  const imageHeight = firstNumber(findEntry(primaryEntries, 0x0101));
  if (imageWidth !== undefined) result.imageWidth = imageWidth;
  if (imageHeight !== undefined) result.imageHeight = imageHeight;

  const exifPointer = firstNumber(findEntry(primaryEntries, 0x8769));
  if (exifPointer !== undefined) {
    const exifEntries = entriesAt(tiffOffset + exifPointer);
    addTextFields(exifEntries, { 0x9003: 'dateTimeOriginal', 0x9286: 'userComment' });
    const pixelWidth = firstNumber(findEntry(exifEntries, 0xa002));
    const pixelHeight = firstNumber(findEntry(exifEntries, 0xa003));
    if (pixelWidth !== undefined) result.pixelWidth = pixelWidth;
    if (pixelHeight !== undefined) result.pixelHeight = pixelHeight;
  }

  const gpsPointer = firstNumber(findEntry(primaryEntries, 0x8825));
  if (gpsPointer !== undefined) {
    const gpsEntries = entriesAt(tiffOffset + gpsPointer);
    const latitude = decimalCoordinate(
      numericValues(findEntry(gpsEntries, 0x0002)),
      textValue(findEntry(gpsEntries, 0x0001)),
      90,
      'N',
      'S',
    );
    const longitude = decimalCoordinate(
      numericValues(findEntry(gpsEntries, 0x0004)),
      textValue(findEntry(gpsEntries, 0x0003)),
      180,
      'E',
      'W',
    );
    if (latitude) result.gpsLatitude = latitude;
    if (longitude) result.gpsLongitude = longitude;
    const altitude = numericValues(findEntry(gpsEntries, 0x0006))?.[0];
    const altitudeReference = firstNumber(findEntry(gpsEntries, 0x0005));
    if (altitude !== undefined) result.gpsAltitudeMeters = altitudeReference === 1 ? -altitude : altitude;
  }
  return Object.keys(result).length ? result : null;
}

export async function extractImageMetadata(file: Blob): Promise<Record<string, unknown> | null> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8;
  if (isJpeg) {
    let offset = 2;
    while (offset + 4 < bytes.length) {
      if (bytes[offset] !== 0xff) {
        offset += 1;
        continue;
      }
      const marker = bytes[offset + 1];
      if (marker === 0xda || marker === 0xd9) break;
      const length = view.getUint16(offset + 2);
      if (length < 2 || offset + 2 + length > bytes.length) break;
      if (marker === 0xe1 && length >= 8 && readAscii(view, offset + 4, 6) === 'Exif\0\0') {
        return parseTiff(view, offset + 10);
      }
      offset += 2 + length;
    }
    return null;
  }

  const isPng = bytes.length >= 8 && [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
    .every((byte, index) => bytes[index] === byte);
  if (isPng) {
    let offset = 8;
    while (offset + 12 <= bytes.length) {
      const length = view.getUint32(offset);
      if (length > bytes.length - offset - 12) break;
      const chunkType = readAscii(view, offset + 4, 4);
      if (chunkType === 'eXIf') return parseTiff(view, offset + 8);
      if (chunkType === 'IEND') break;
      offset += 12 + length;
    }
    return null;
  }

  const isWebP = bytes.length >= 12 && readAscii(view, 0, 4) === 'RIFF' && readAscii(view, 8, 4) === 'WEBP';
  if (isWebP) {
    let offset = 12;
    while (offset + 8 <= bytes.length) {
      const chunkType = readAscii(view, offset, 4);
      const length = view.getUint32(offset + 4, true);
      if (length > bytes.length - offset - 8) break;
      if (chunkType === 'EXIF') {
        const dataOffset = offset + 8;
        const exifPrefix = length >= 6 && readAscii(view, dataOffset, 6) === 'Exif\0\0' ? 6 : 0;
        return parseTiff(view, dataOffset + exifPrefix);
      }
      offset += 8 + length + (length % 2);
    }
    return null;
  }

  const isTiff = (bytes[0] === 0x49 && bytes[1] === 0x49 && bytes[2] === 0x2a && bytes[3] === 0)
    || (bytes[0] === 0x4d && bytes[1] === 0x4d && bytes[2] === 0 && bytes[3] === 0x2a);
  return isTiff ? parseTiff(view, 0) : null;
}
