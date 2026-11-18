// المسؤولة: لونا
// TODO (اليوم 2): Magic Bytes لـ JPG, PNG, PDF, ZIP, GIF, TIFF, EXE ← Extension Mismatch

export interface SignatureResult {
  detectedType: string | null;
  extensionMatch: boolean | null;
}

const signatures: { type: string; extensions: string[]; bytes: number[]; offset?: number }[] = [
  { type: 'JPEG image', extensions: ['jpg', 'jpeg'], bytes: [0xff, 0xd8, 0xff] },
  { type: 'PNG image', extensions: ['png'], bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { type: 'GIF image', extensions: ['gif'], bytes: [0x47, 0x49, 0x46, 0x38] },
  { type: 'WebP image', extensions: ['webp'], bytes: [0x52, 0x49, 0x46, 0x46], offset: 0 },
  { type: 'TIFF image', extensions: ['tif', 'tiff'], bytes: [0x49, 0x49, 0x2a, 0x00] },
  { type: 'TIFF image', extensions: ['tif', 'tiff'], bytes: [0x4d, 0x4d, 0x00, 0x2a] },
  { type: 'PDF document', extensions: ['pdf'], bytes: [0x25, 0x50, 0x44, 0x46] },
  { type: 'ZIP archive', extensions: ['zip', 'docx', 'xlsx', 'pptx'], bytes: [0x50, 0x4b, 0x03, 0x04] },
  { type: 'Windows executable', extensions: ['exe', 'dll'], bytes: [0x4d, 0x5a] },
];

export async function detectFileSignature(file: Blob, extension: string): Promise<SignatureResult> {
  const bytes = new Uint8Array(await file.slice(0, 16).arrayBuffer());
  const signature = signatures.find(({ bytes: magic, offset = 0 }) =>
    magic.every((byte, index) => bytes[index + offset] === byte),
  );

  if (!signature) return { detectedType: null, extensionMatch: null };
  if (signature.type === 'WebP image') {
    const webp = bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50;
    if (!webp) return { detectedType: null, extensionMatch: null };
  }
  return {
    detectedType: signature.type,
    extensionMatch: signature.extensions.includes(extension.toLowerCase()),
  };
}
