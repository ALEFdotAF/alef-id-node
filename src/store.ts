import type { AuthorizationStateStore, AuthorizationTransaction } from './types.js';

export class MemoryAuthorizationStore implements AuthorizationStateStore {
  private readonly transactions = new Map<string, AuthorizationTransaction>();

  constructor(private readonly capacity = 10_000) {
    if (!Number.isInteger(capacity) || capacity < 1) {
      throw new RangeError('MemoryAuthorizationStore capacity must be a positive integer');
    }
  }

  async save(transaction: AuthorizationTransaction): Promise<void> {
    this.removeExpired();
    if (this.transactions.has(transaction.state)) {
      throw new Error('An authorization transaction with this state already exists');
    }
    if (this.transactions.size >= this.capacity) {
      throw new Error('MemoryAuthorizationStore capacity exceeded');
    }
    this.transactions.set(transaction.state, { ...transaction });
  }

  async consume(state: string): Promise<AuthorizationTransaction | undefined> {
    const transaction = this.transactions.get(state);
    if (transaction === undefined) return undefined;
    this.transactions.delete(state);
    if (transaction.expiresAt <= Date.now()) return undefined;
    return { ...transaction };
  }

  private removeExpired(): void {
    const now = Date.now();
    for (const [state, transaction] of this.transactions) {
      if (transaction.expiresAt <= now) this.transactions.delete(state);
    }
  }
}

export type { AuthorizationStateStore, AuthorizationTransaction } from './types.js';
