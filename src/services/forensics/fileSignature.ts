// المسؤولة: لونا
// TODO (اليوم 2): Magic Bytes لـ JPG, PNG, PDF, ZIP, GIF, TIFF, EXE ← Extension Mismatch

export interface SignatureResult {
  detectedType: string | null;
  extensionMatch: boolean | null;
}

export async function detectFileSignature(_file: Blob, _extension: string): Promise<SignatureResult> {
  return { detectedType: null, extensionMatch: null };
}
