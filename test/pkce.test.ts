import { describe, expect, it } from 'vitest';
import { createCodeChallenge, generatePkcePair, generateSecureValue } from '../src/pkce.js';

describe('PKCE and random values', () => {
  it('implements the RFC 7636 S256 test vector', () => {
    expect(createCodeChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    );
  });

  it('generates high-entropy S256 verifier pairs without padding', () => {
    const first = generatePkcePair();
    const second = generatePkcePair();
    expect(first.verifier).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(first.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(first.method).toBe('S256');
    expect(first.challenge).toBe(createCodeChallenge(first.verifier));
    expect(first.verifier).not.toBe(second.verifier);
  });

  it('rejects invalid verifier input and generates distinct state values', () => {
    expect(() => createCodeChallenge('too-short')).toThrow();
    expect(generateSecureValue()).not.toBe(generateSecureValue());
    expect(generateSecureValue()).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
