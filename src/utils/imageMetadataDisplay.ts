import { metadataLabel } from './metadataLabels';

export interface ImageMetadataField {
  key: string;
  label: string;
  value: string;
  direction: 'ltr' | 'auto';
}

const fieldOrder = [
  'cameraMake',
  'cameraModel',
  'software',
  'dateTimeOriginal',
  'dateTimeDigitized',
  'dateTime',
  'iso',
  'aperture',
  'exposureTime',
  'gpsLatitude',
  'gpsLongitude',
  'gpsAltitudeMeters',
  'userComment',
];

const excludedDimensionKeys = new Set(['imageWidth', 'imageHeight', 'pixelWidth', 'pixelHeight']);
const ltrValueKeys = new Set([
  'dateTimeOriginal',
  'dateTimeDigitized',
  'dateTime',
  'iso',
  'aperture',
  'exposureTime',
  'gpsLatitude',
  'gpsLongitude',
  'gpsAltitudeMeters',
  'imageDimensions',
]);

function availableValue(value: unknown): value is string | number {
  return (typeof value === 'string' && value.trim().length > 0)
    || (typeof value === 'number' && Number.isFinite(value));
}

function validDimension(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function validCoordinate(value: unknown, minimum: number, maximum: number): value is string | number {
  if (!availableValue(value)) return false;
  const coordinate = Number(value);
  return Number.isFinite(coordinate) && coordinate >= minimum && coordinate <= maximum;
}

function formatValue(key: string, value: string | number): string {
  const text = String(value);
  if (key !== 'dateTimeOriginal' && key !== 'dateTimeDigitized' && key !== 'dateTime') return text;
  const dateParts = /^(\d{4})[-/:](\d{2})[-/:](\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(text);
  return dateParts
    ? `${dateParts[1]}/${dateParts[2]}/${dateParts[3]} ${dateParts[4]}:${dateParts[5]}:${dateParts[6]}`
    : text;
}

export function imageDimensionsValue(metadata: Record<string, unknown>): string | undefined {
  const width = metadata.imageWidth ?? metadata.pixelWidth;
  const height = metadata.imageHeight ?? metadata.pixelHeight;
  if (!validDimension(width) || !validDimension(height)) return undefined;
  return `${width} × ${height} px`;
}

export function imageMetadataFields(
  metadata: Record<string, unknown>,
  includeDimensions = false,
): ImageMetadataField[] {
  const keys = new Set(fieldOrder);
  const entries = new Map<string, string | number>();
  const dateKeys = ['dateTimeOriginal', 'dateTimeDigitized', 'dateTime'];
  const shownDates = new Set<string>();
  for (const key of fieldOrder) {
    if (dateKeys.includes(key)) continue;
    const value = metadata[key];
    if (availableValue(value)) entries.set(key, value);
  }
  for (const key of dateKeys) {
    const value = metadata[key];
    if (!availableValue(value)) continue;
    const normalized = formatValue(key, value);
    if (shownDates.has(normalized)) continue;
    shownDates.add(normalized);
    entries.set(key, value);
  }

  const latitude = metadata.gpsLatitude;
  const longitude = metadata.gpsLongitude;
  if (!validCoordinate(latitude, -90, 90) || !validCoordinate(longitude, -180, 180)) {
    entries.delete('gpsLatitude');
    entries.delete('gpsLongitude');
  }

  if (includeDimensions) {
    const dimensions = imageDimensionsValue(metadata);
    if (dimensions) entries.set('imageDimensions', dimensions);
  }

  for (const [key, value] of Object.entries(metadata)) {
    if (keys.has(key) || excludedDimensionKeys.has(key) || key === 'imageDimensions') continue;
    if (key === 'gpsLatitude' || key === 'gpsLongitude') continue;
    if (availableValue(value)) entries.set(key, value);
  }

  const orderedKeys = [...fieldOrder];
  if (entries.has('imageDimensions')) {
    orderedKeys.splice(5, 0, 'imageDimensions');
  }
  for (const key of entries.keys()) {
    if (!orderedKeys.includes(key)) orderedKeys.push(key);
  }

  return orderedKeys.flatMap((key) => {
    const value = entries.get(key);
    if (!availableValue(value)) return [];
    return [{
      key,
      label: metadataLabel(key),
      value: formatValue(key, value),
      direction: ltrValueKeys.has(key) ? 'ltr' as const : 'auto' as const,
    }];
  });
}
