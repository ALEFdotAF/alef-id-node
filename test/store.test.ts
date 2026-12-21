import { describe, expect, it, vi } from 'vitest';
import { MemoryAuthorizationStore, type AuthorizationTransaction } from '../src/store.js';

const transaction: AuthorizationTransaction = {
  state: 'state-1',
  nonce: 'nonce-1',
  codeVerifier: 'verifier-1',
  redirectUri: 'https://app.example.test/callback',
  createdAt: Date.now(),
  expiresAt: Date.now() + 60_000,
};

describe('MemoryAuthorizationStore', () => {
  it('atomically consumes a transaction only once', async () => {
    const store = new MemoryAuthorizationStore();
    await store.save(transaction);
    await expect(store.consume(transaction.state)).resolves.toEqual(transaction);
    await expect(store.consume(transaction.state)).resolves.toBeUndefined();
  });

  it('does not return expired transactions', async () => {
    vi.useFakeTimers();
    try {
      const store = new MemoryAuthorizationStore();
      await store.save(transaction);
      vi.advanceTimersByTime(60_001);
      await expect(store.consume(transaction.state)).resolves.toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it('rejects duplicate state and enforces its capacity', async () => {
    const store = new MemoryAuthorizationStore(1);
    await store.save(transaction);
    await expect(store.save(transaction)).rejects.toThrow('already exists');
    await expect(store.save({ ...transaction, state: 'state-2' })).rejects.toThrow('capacity');
  });
});
