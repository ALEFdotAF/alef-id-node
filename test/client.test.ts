import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AlefIdClient,
  MemoryAuthorizationStore,
  OAuthError,
  TokenValidationError,
} from '../src/index.js';
import { LocalOidcProvider } from './helpers.js';

let provider: LocalOidcProvider;

beforeEach(async () => {
  provider = await LocalOidcProvider.start();
});

afterEach(async () => {
  await provider.close();
});

function publicClient(store = new MemoryAuthorizationStore()): AlefIdClient {
  return new AlefIdClient({
    issuer: provider.issuer,
    clientId: 'client-1',
    clientType: 'public',
    redirectUri: 'https://app.example.test/callback',
    store,
    allowInsecureHttp: true,
  });
}

async function begin(client: AlefIdClient) {
  const authorization = await client.createAuthorizationUrl();
  const callback = new URL('https://app.example.test/callback');
  callback.searchParams.set('code', 'valid-code');
  callback.searchParams.set('state', authorization.state);
  provider.expectedNonce = authorization.nonce;
  return { authorization, callback: callback.toString() };
}

describe('AlefIdClient authorization-code flow', () => {
  it('discovers metadata and creates an S256 authorization request with server-side state', async () => {
    const client = publicClient();
    const result = await client.createAuthorizationUrl({ scopes: ['profile', 'email'] });
    const url = new URL(result.url);

    expect(url.origin + url.pathname).toBe(`${provider.issuer}/authorize`);
    expect(url.searchParams.get('client_id')).toBe('client-1');
    expect(url.searchParams.get('redirect_uri')).toBe('https://app.example.test/callback');
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('scope')).toBe('openid profile email');
    expect(url.searchParams.get('state')).toBe(result.state);
    expect(url.searchParams.get('nonce')).toBe(result.nonce);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.has('code_verifier')).toBe(false);
    expect(url.searchParams.has('client_secret')).toBe(false);
  });

  it('completes the callback, validates the ID token, and consumes state', async () => {
    const client = publicClient();
    const { callback, authorization } = await begin(client);
    const result = await client.handleCallback(callback);

    expect(result.claims['sub']).toBe('user-123');
    expect(result.claims['nonce']).toBe(authorization.nonce);
    expect(result.tokens.accessToken).toBe('access-token-sensitive');
    expect(result.tokens.refreshToken).toBe('refresh-token-sensitive');
    expect(result.tokens.idToken).toBeDefined();

    const tokenRequest = provider.requestsFor('/token')[0];
    expect(tokenRequest).toBeDefined();
    const body = new URLSearchParams(tokenRequest?.body);
    expect(body.get('grant_type')).toBe('authorization_code');
    expect(body.get('code')).toBe('valid-code');
    expect(body.get('redirect_uri')).toBe('https://app.example.test/callback');
    expect(body.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(body.has('client_secret')).toBe(false);
    expect(tokenRequest?.headers.authorization).toBeUndefined();

    await expect(client.handleCallback(callback)).rejects.toThrow('state');
  });

  it('rejects a mismatched state before sending the code to the token endpoint', async () => {
    const client = publicClient();
    const { callback } = await begin(client);
    const attackerCallback = new URL(callback);
    attackerCallback.searchParams.set('state', 'attacker-state');

    await expect(client.handleCallback(attackerCallback.toString())).rejects.toThrow('state');
    expect(provider.requestsFor('/token')).toHaveLength(0);
  });

  it('rejects an expired authorization transaction', async () => {
    const store = new MemoryAuthorizationStore();
    const client = publicClient(store);
    const originalSave = store.save.bind(store);
    store.save = async (transaction) => {
      await originalSave({ ...transaction, expiresAt: Date.now() - 1 });
    };
    const { callback } = await begin(client);

    await expect(client.handleCallback(callback)).rejects.toThrow('state');
    expect(provider.requestsFor('/token')).toHaveLength(0);
  });

  it.each([
    ['issuer', { iss: 'https://attacker.example.test' }],
    ['audience', { aud: 'another-client' }],
    ['authorized party', { aud: ['client-1', 'another-client'], azp: 'another-client' }],
    ['subject', { sub: undefined }],
    ['expiration', { exp: undefined }],
    ['issued-at time', { iat: undefined }],
    ['future issued-at time', { iat: Math.floor(Date.now() / 1000) + 600 }],
  ])('rejects an invalid %s', async (_name, claims) => {
    provider.idTokenOptions = { claims };
    const client = publicClient();
    const { callback } = await begin(client);
    await expect(client.handleCallback(callback)).rejects.toBeInstanceOf(TokenValidationError);
  });

  it('rejects an expired token', async () => {
    provider.idTokenOptions = {
      claims: { exp: Math.floor(Date.now() / 1000) - 600 },
    };
    const client = publicClient();
    const { callback } = await begin(client);
    await expect(client.handleCallback(callback)).rejects.toBeInstanceOf(TokenValidationError);
  });

  it('rejects an incorrect nonce', async () => {
    provider.idTokenOptions = { claims: { nonce: 'attacker-nonce' } };
    const client = publicClient();
    const { callback } = await begin(client);
    await expect(client.handleCallback(callback)).rejects.toBeInstanceOf(TokenValidationError);
  });

  it('requires a kid and rejects an unknown kid', async () => {
    provider.idTokenOptions = { kid: '' };
    const missingKidClient = publicClient();
    const missingKid = await begin(missingKidClient);
    await expect(missingKidClient.handleCallback(missingKid.callback)).rejects.toThrow('kid');

    provider.idTokenOptions = { kid: 'unknown-key' };
    const unknownKidClient = publicClient();
    const unknownKid = await begin(unknownKidClient);
    await expect(unknownKidClient.handleCallback(unknownKid.callback)).rejects.toBeInstanceOf(
      TokenValidationError,
    );
  });

  it('rejects a token signed by an untrusted key', async () => {
    const otherProvider = await LocalOidcProvider.start();
    try {
      const foreignToken = await otherProvider.issueIdToken('nonce', {
        claims: { iss: provider.issuer },
      });
      provider.tokenPayloadOverride = {
        access_token: 'access-token-sensitive',
        token_type: 'Bearer',
        id_token: foreignToken,
      };
      const client = publicClient();
      const { callback } = await begin(client);
      await expect(client.handleCallback(callback)).rejects.toBeInstanceOf(TokenValidationError);
    } finally {
      await otherProvider.close();
    }
  });

  it('turns provider OAuth failures into typed errors without token response bodies', async () => {
    provider.tokenStatus = 400;
    const client = publicClient();
    const { callback } = await begin(client);
    const promise = client.handleCallback(callback);
    await expect(promise).rejects.toBeInstanceOf(OAuthError);
    await expect(promise).rejects.toThrow('invalid_grant');
    await expect(promise).rejects.not.toThrow('Do not reflect credentials');
  });

  it('caches discovery metadata', async () => {
    const client = publicClient();
    await client.discover();
    await client.discover();
    expect(provider.requestsFor('/.well-known/openid-configuration')).toHaveLength(1);
  });
});

describe('token and session helpers', () => {
  it('exchanges an authorization code with an explicit verifier', async () => {
    const client = publicClient();
    provider.expectedNonce = 'expected-nonce';
    const tokens = await client.exchangeAuthorizationCode('valid-code', 'a'.repeat(43));
    expect(tokens.accessToken).toBe('access-token-sensitive');
    const body = new URLSearchParams(provider.requestsFor('/token')[0]?.body);
    expect(body.get('code_verifier')).toBe('a'.repeat(43));
  });

  it('refreshes tokens without putting the refresh token in the URL', async () => {
    const client = publicClient();
    const tokens = await client.refreshToken('refresh-token-sensitive', ['profile']);
    expect(tokens.accessToken).toBe('access-token-sensitive');
    expect(tokens.refreshToken).toBe('refresh-token-sensitive');
    const request = provider.requestsFor('/token')[0];
    expect(request?.path).toBe('/token');
    const body = new URLSearchParams(request?.body);
    expect(body.get('grant_type')).toBe('refresh_token');
    expect(body.get('refresh_token')).toBe('refresh-token-sensitive');
    expect(body.get('scope')).toBe('profile');
  });

  it('rejects a refreshed ID token that fails validation', async () => {
    provider.tokenPayloadOverride = {
      access_token: 'access-token-sensitive',
      token_type: 'Bearer',
      id_token: 'not-a-jwt',
    };
    await expect(publicClient().refreshToken('refresh-token-sensitive')).rejects.toBeInstanceOf(
      TokenValidationError,
    );
  });

  it('accepts a valid refreshed ID token without requiring a nonce', async () => {
    const idToken = await provider.issueIdToken('unused-nonce', { claims: { nonce: undefined } });
    provider.tokenPayloadOverride = {
      access_token: 'access-token-sensitive',
      token_type: 'Bearer',
      expires_in: 300,
      id_token: idToken,
    };
    const tokens = await publicClient().refreshToken('refresh-token-sensitive');
    expect(tokens.idToken).toBe(idToken);
  });

  it('revokes and introspects tokens using POST bodies', async () => {
    const client = publicClient();
    await client.revokeToken('refresh-token-sensitive', 'refresh_token');
    const introspection = await client.introspectToken('access-token-sensitive', 'access_token');

    expect(introspection['active']).toBe(true);
    expect(new URLSearchParams(provider.requestsFor('/revoke')[0]?.body).get('token')).toBe(
      'refresh-token-sensitive',
    );
    expect(new URLSearchParams(provider.requestsFor('/introspect')[0]?.body).get('token')).toBe(
      'access-token-sensitive',
    );
  });

  it('sends UserInfo access tokens only in the Authorization header', async () => {
    const client = publicClient();
    const userInfo = await client.getUserInfo('access-token-sensitive', 'user-123');
    expect(userInfo['name']).toBe('Test User');
    expect(userInfo['sub']).toBe('user-123');
    const request = provider.requestsFor('/userinfo')[0];
    expect(request?.headers.authorization).toBe('Bearer access-token-sensitive');
    expect(request?.path).not.toContain('access-token-sensitive');
    expect(request?.body).toBe('');
  });

  it('builds end-session URLs without token hints', async () => {
    const client = publicClient();
    const url = new URL(
      await client.createEndSessionUrl({
        postLogoutRedirectUri: 'https://app.example.test/signed-out',
        postLogoutRedirectUris: ['https://app.example.test/signed-out'],
        state: 'logout-state',
      }),
    );
    expect(url.origin + url.pathname).toBe(`${provider.issuer}/logout`);
    expect(url.searchParams.get('client_id')).toBe('client-1');
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe(
      'https://app.example.test/signed-out',
    );
    expect(url.searchParams.get('state')).toBe('logout-state');
    expect(url.searchParams.has('id_token_hint')).toBe(false);
  });

  it('authenticates confidential clients with HTTP Basic by default', async () => {
    const client = new AlefIdClient({
      issuer: provider.issuer,
      clientId: 'client-1',
      clientType: 'confidential',
      clientSecret: 'server-secret',
      redirectUri: 'https://app.example.test/callback',
      store: new MemoryAuthorizationStore(),
      allowInsecureHttp: true,
    });
    await client.refreshToken('refresh-token-sensitive');
    const request = provider.requestsFor('/token')[0];
    expect(request?.headers.authorization).toMatch(/^Basic /);
    expect(new URLSearchParams(request?.body).has('client_secret')).toBe(false);
  });
});


describe('confidential client authentication options', () => {
  it('supports client_secret_post without an Authorization header', async () => {
    const client = new AlefIdClient({
      issuer: provider.issuer,
      clientId: 'client-1',
      clientType: 'confidential',
      clientSecret: 'server-secret',
      clientAuthentication: 'client_secret_post',
      redirectUri: 'https://app.example.test/callback',
      store: new MemoryAuthorizationStore(),
      allowInsecureHttp: true,
    });
    await client.refreshToken('refresh-token-sensitive');
    const request = provider.requestsFor('/token')[0];
    const body = new URLSearchParams(request?.body);
    expect(request?.headers.authorization).toBeUndefined();
    expect(body.get('client_id')).toBe('client-1');
    expect(body.get('client_secret')).toBe('server-secret');
  });
});
