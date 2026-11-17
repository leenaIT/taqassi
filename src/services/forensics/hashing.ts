// المسؤولة: لونا
// SHA-256 عبر Web Crypto (يحتاج HTTPS أو localhost)

export async function sha256(file: Blob): Promise<string> {
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function verifyHash(actual: string, expected: string): 'match' | 'mismatch' {
  return actual.toLowerCase() === expected.trim().toLowerCase() ? 'match' : 'mismatch';
}
