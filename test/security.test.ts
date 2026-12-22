import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AlefIdClient,
  type AlefIdClientOptions,
  ConfigurationError,
  MemoryAuthorizationStore,
  OAuthError,
  ProtocolError,
  TokenValidationError,
} from '../src/index.js';
import { LocalOidcProvider } from './helpers.js';

let provider: LocalOidcProvider;

beforeEach(async () => {
  provider = await LocalOidcProvider.start();
});

afterEach(async () => {
  vi.restoreAllMocks();
  await provider.close();
});

function client(redirectUri = 'https://app.example.test/callback'): AlefIdClient {
  return new AlefIdClient({
    issuer: provider.issuer,
    clientId: 'client-1',
    clientType: 'public',
    redirectUri,
    store: new MemoryAuthorizationStore(),
    allowInsecureHttp: true,
  });
}

describe('configuration and transport security', () => {
  it('requires HTTPS by default', () => {
    expect(
      () =>
        new AlefIdClient({
          issuer: 'http://example.test',
          clientId: 'client-1',
          clientType: 'public',
          redirectUri: 'https://app.example.test/callback',
          store: new MemoryAuthorizationStore(),
        }),
    ).toThrow('HTTPS');
  });

  it('requires a secret for confidential clients and forbids one for public clients', () => {
    const base = {
      issuer: provider.issuer,
      clientId: 'client-1',
      redirectUri: 'https://app.example.test/callback',
      store: new MemoryAuthorizationStore(),
      allowInsecureHttp: true,
    };
    expect(
      () => new AlefIdClient({ ...base, clientType: 'confidential' } as unknown as AlefIdClientOptions),
    ).toThrow('clientSecret');
    expect(
      () =>
        new AlefIdClient({
          ...base,
          clientType: 'public',
          clientSecret: 'must-not-be-here',
        } as unknown as AlefIdClientOptions),
    ).toThrow('public');
  });

  it('rejects insecure redirects, URL credentials, fragments, and malformed configuration', () => {
    expect(() => client('http://app.example.test/callback')).toThrow(ConfigurationError);
    expect(() => client('https://user:pass@app.example.test/callback')).toThrow(ConfigurationError);
    expect(() => client('https://app.example.test/callback#fragment')).toThrow(ConfigurationError);
    expect(() => client('not a URL')).toThrow(ConfigurationError);
  });

  it('validates that discovery returns the exact configured issuer', async () => {
    provider.discoveryPayloadOverride = { issuer: 'https://attacker.example.test' };
    await expect(client().discover()).rejects.toThrow('issuer');
  });

  it('rejects providers that do not advertise S256', async () => {
    provider.discoveryPayloadOverride = { code_challenge_methods_supported: ['plain'] };
    await expect(client().createAuthorizationUrl()).rejects.toThrow('S256');
  });

  it('does not follow redirects for authenticated token requests', async () => {
    provider.discoveryPayloadOverride = { token_endpoint: `${provider.issuer}/redirect` };
    await expect(client().refreshToken('refresh-token-sensitive')).rejects.toThrow();
  });
});

describe('callback and redirect validation', () => {
  it.each([
    ['origin', 'https://attacker.example.test/callback'],
    ['path', 'https://app.example.test/other'],
    ['protocol', 'http://app.example.test/callback'],
  ])('rejects a callback with a different redirect %s', async (_name, prefix) => {
    const sdk = client();
    const authorization = await sdk.createAuthorizationUrl();
    provider.expectedNonce = authorization.nonce;
    const callback = new URL(prefix);
    callback.searchParams.set('code', 'valid-code');
    callback.searchParams.set('state', authorization.state);
    await expect(sdk.handleCallback(callback.toString())).rejects.toThrow('redirect');
    expect(provider.requestsFor('/token')).toHaveLength(0);
  });

  it('preserves and validates fixed redirect query parameters', async () => {
    const sdk = client('https://app.example.test/callback?tenant=one');
    const authorization = await sdk.createAuthorizationUrl();
    provider.expectedNonce = authorization.nonce;
    const callback = new URL('https://app.example.test/callback?tenant=two');
    callback.searchParams.set('code', 'valid-code');
    callback.searchParams.set('state', authorization.state);
    await expect(sdk.handleCallback(callback.toString())).rejects.toThrow('redirect');
  });

  it('rejects duplicate or missing code and state parameters', async () => {
    const sdk = client();
    const authorization = await sdk.createAuthorizationUrl();
    const callback = new URL('https://app.example.test/callback');
    callback.searchParams.append('code', 'one');
    callback.searchParams.append('code', 'two');
    callback.searchParams.set('state', authorization.state);
    await expect(sdk.handleCallback(callback.toString())).rejects.toThrow('exactly one code');

    const missingState = new URL('https://app.example.test/callback?code=one');
    await expect(sdk.handleCallback(missingState.toString())).rejects.toThrow('state');
  });

  it('validates the optional OAuth issuer response parameter', async () => {
    const sdk = client();
    const authorization = await sdk.createAuthorizationUrl();
    const callback = new URL('https://app.example.test/callback');
    callback.searchParams.set('code', 'valid-code');
    callback.searchParams.set('state', authorization.state);
    callback.searchParams.set('iss', 'https://attacker.example.test');
    await expect(sdk.handleCallback(callback.toString())).rejects.toThrow('issuer');
  });
});

describe('sensitive-data handling', () => {
  it('never writes tokens or secrets to console output', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const info = vi.spyOn(console, 'info').mockImplementation(() => undefined);
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const sdk = client();
    const authorization = await sdk.createAuthorizationUrl();
    provider.expectedNonce = authorization.nonce;
    const callback = new URL('https://app.example.test/callback');
    callback.searchParams.set('code', 'valid-code');
    callback.searchParams.set('state', authorization.state);
    await sdk.handleCallback(callback.toString());
    await sdk.getUserInfo('access-token-sensitive', 'user-123');

    for (const spy of [log, info, warn, error]) {
      expect(spy).not.toHaveBeenCalled();
    }
  });

  it('does not expose client secrets or response bodies in typed errors', async () => {
    provider.tokenStatus = 400;
    const sdk = new AlefIdClient({
      issuer: provider.issuer,
      clientId: 'client-1',
      clientType: 'confidential',
      clientSecret: 'server-secret-sensitive',
      redirectUri: 'https://app.example.test/callback',
      store: new MemoryAuthorizationStore(),
      allowInsecureHttp: true,
    });
    const thrown = await sdk.refreshToken('refresh-token-sensitive').catch((reason: unknown) => reason);
    expect(thrown).toBeInstanceOf(OAuthError);
    expect(String(thrown)).not.toContain('server-secret-sensitive');
    expect(String(thrown)).not.toContain('refresh-token-sensitive');
    expect(String(thrown)).not.toContain('Do not reflect credentials');
  });

  it('rejects malformed successful responses without returning untrusted data', async () => {
    provider.tokenPayloadOverride = { access_token: 42, token_type: 'Bearer' };
    await expect(client().refreshToken('refresh-token-sensitive')).rejects.toBeInstanceOf(
      ProtocolError,
    );
  });

  it('rejects non-Bearer token responses', async () => {
    provider.tokenPayloadOverride = { access_token: 'access-token-sensitive', token_type: 'mac' };
    await expect(client().refreshToken('refresh-token-sensitive')).rejects.toThrow('Bearer');
  });

  it('rejects a UserInfo subject that does not match the ID token subject', async () => {
    provider.userInfoPayload = { sub: 'attacker-sub', name: 'Nope' };
    await expect(client().getUserInfo('access-token-sensitive', 'user-123')).rejects.toBeInstanceOf(
      TokenValidationError,
    );
  });

  it('rejects an active introspection result issued to another client', async () => {
    provider.introspectionPayload = {
      active: true,
      client_id: 'other-client',
      aud: 'other-client',
      sub: 'user-123',
    };
    await expect(client().introspectToken('access-token-sensitive')).rejects.toBeInstanceOf(
      TokenValidationError,
    );
  });

  it('rejects an active introspection result for an expired token', async () => {
    provider.introspectionPayload = {
      active: true,
      client_id: 'client-1',
      exp: Math.floor(Date.now() / 1000) - 600,
    };
    await expect(client().introspectToken('access-token-sensitive')).rejects.toBeInstanceOf(
      TokenValidationError,
    );
  });

  it('does not expose browser storage APIs or token persistence in its public surface', async () => {
    const sdk = client();
    expect('localStorage' in globalThis).toBe(false);
    expect(sdk).not.toHaveProperty('storage');
    expect(sdk).not.toHaveProperty('saveTokens');
    expect(sdk).not.toHaveProperty('loadTokens');
  });
});


describe('protocol hardening', () => {
  it.each([
    ['non-JSON', '/text', 'non-JSON'],
    ['malformed JSON', '/bad-json', 'malformed JSON'],
    ['a non-object response', '/array', 'non-object'],
    ['an oversized body', '/huge', 'size limit'],
  ])('rejects %s from a successful endpoint', async (_name, path, message) => {
    provider.discoveryPayloadOverride = { token_endpoint: `${provider.issuer}${path}` };
    await expect(client().refreshToken('refresh-token-sensitive')).rejects.toThrow(message);
  });

  it('rejects an oversized JWKS document', async () => {
    provider.jwksPayloadOverride = `{"keys":[],"pad":"${'x'.repeat(1_100_000)}"}`;
    const sdk = client();
    const authorization = await sdk.createAuthorizationUrl();
    provider.expectedNonce = authorization.nonce;
    const callback = new URL('https://app.example.test/callback');
    callback.searchParams.set('code', 'valid-code');
    callback.searchParams.set('state', authorization.state);
    await expect(sdk.handleCallback(callback.toString())).rejects.toBeInstanceOf(TokenValidationError);
  });

  it('does not follow JWKS redirects', async () => {
    provider.discoveryPayloadOverride = { jwks_uri: `${provider.issuer}/redirect` };
    const sdk = client();
    const authorization = await sdk.createAuthorizationUrl();
    provider.expectedNonce = authorization.nonce;
    const callback = new URL('https://app.example.test/callback');
    callback.searchParams.set('code', 'valid-code');
    callback.searchParams.set('state', authorization.state);
    await expect(sdk.handleCallback(callback.toString())).rejects.toBeInstanceOf(TokenValidationError);
    expect(provider.requestsFor('/token').length).toBeGreaterThan(0);
    expect(provider.requestsFor('/redirect')).toHaveLength(1);
  });

  it('rejects reserved authorization overrides', async () => {
    await expect(
      client().createAuthorizationUrl({ extraParameters: { code_challenge_method: 'plain' } }),
    ).rejects.toThrow('reserved');
    await expect(
      client().createAuthorizationUrl({ extraParameters: { redirect_uri: 'https://attacker.example.test' } }),
    ).rejects.toThrow('reserved');
    await expect(
      client().createAuthorizationUrl({ extraParameters: { client_secret: 'sensitive-secret' } }),
    ).rejects.toThrow('reserved');
    await expect(
      client().createAuthorizationUrl({ extraParameters: { access_token: 'sensitive-token' } }),
    ).rejects.toThrow('reserved');
    expect(provider.requestsFor('/.well-known/openid-configuration')).toHaveLength(0);
  });

  it('rejects token hints and unlisted post-logout redirects', async () => {
    await expect(
      client().createEndSessionUrl({ extraParameters: { id_token_hint: 'sensitive-id-token' } }),
    ).rejects.toThrow('reserved');
    await expect(
      client().createEndSessionUrl({
        postLogoutRedirectUri: 'https://attacker.example.test/logout',
        postLogoutRedirectUris: ['https://app.example.test/signed-out'],
      }),
    ).rejects.toThrow('exactly match');
  });

  it('rejects unsupported public authentication and insecure signing algorithms', async () => {
    provider.discoveryPayloadOverride = { token_endpoint_auth_methods_supported: ['client_secret_basic'] };
    await expect(client().discover()).rejects.toThrow('public-client');

    const otherProvider = await LocalOidcProvider.start();
    try {
      otherProvider.discoveryPayloadOverride = { id_token_signing_alg_values_supported: ['none'] };
      const sdk = new AlefIdClient({
        issuer: otherProvider.issuer,
        clientId: 'client-1',
        clientType: 'public',
        redirectUri: 'https://app.example.test/callback',
        store: new MemoryAuthorizationStore(),
        allowInsecureHttp: true,
      });
      await expect(sdk.discover()).rejects.toThrow('No secure');
    } finally {
      await otherProvider.close();
    }
  });

  it('rejects missing optional capability endpoints explicitly', async () => {
    provider.discoveryPayloadOverride = {
      userinfo_endpoint: undefined,
      revocation_endpoint: undefined,
      introspection_endpoint: undefined,
      end_session_endpoint: undefined,
    };
    const sdk = client();
    await expect(sdk.getUserInfo('access-token-sensitive', 'user-123')).rejects.toThrow('UserInfo');
    await expect(sdk.revokeToken('access-token-sensitive')).rejects.toThrow('revocation');
    await expect(sdk.introspectToken('access-token-sensitive')).rejects.toThrow('introspection');
    await expect(sdk.createEndSessionUrl()).rejects.toThrow('end-session');
  });
});
