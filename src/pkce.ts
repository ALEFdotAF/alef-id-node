import { createHash, randomBytes } from 'node:crypto';

export interface PkcePair {
  verifier: string;
  challenge: string;
  method: 'S256';
}

export function generateSecureValue(): string {
  return randomBytes(32).toString('base64url');
}

export function createCodeChallenge(verifier: string): string {
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) {
    throw new TypeError('PKCE verifier must contain 43 to 128 RFC 7636 characters');
  }
  return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

export function generatePkcePair(): PkcePair {
  const verifier = generateSecureValue();
  return {
    verifier,
    challenge: createCodeChallenge(verifier),
    method: 'S256',
  };
}
