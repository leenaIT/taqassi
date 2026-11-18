import { describe, expect, it } from 'vitest';
import { sha256, verifyHash } from './hashing';

describe('SHA-256 hashing', () => {
  it('matches the standard digest for a known clean payload', async () => {
    expect(await sha256(new Blob(['abc']))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('hashes an empty file deterministically', async () => {
    expect(await sha256(new Blob([]))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
  });

  it('compares hashes case-insensitively and trims the reference', () => {
    expect(verifyHash('A1B2', ' a1b2 ')).toBe('match');
    expect(verifyHash('a1b2', 'a1b3')).toBe('mismatch');
    expect(verifyHash('', '')).toBe('match');
  });
});
