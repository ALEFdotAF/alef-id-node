# ALEF ID Node.js SDK — `@alefdotaf/id-node` (0.1.1)

**Package:** `@alefdotaf/id-node` · **Version:** `0.1.1` · **Runtime:** Node.js 20.18.1+ · **License:** MIT

> **Status:** Local source and unit-test deliverable. Live ALEF ID interoperability, OIDC certification, and public package-registry publication are not claimed; see the verification and live-integration sections below.

## Package details

| Field | Value |
| --- | --- |
| Package | `@alefdotaf/id-node` |
| Version | `0.1.1` |
| Runtime | Node.js 20.18.1+ |
| Product | ALEF ID OAuth 2.0 / OpenID Connect |
| Repository | `https://github.com/ALEFdotAF/alef-id-node` |
| Brand and login elements | [`BRAND.md`](https://github.com/ALEFdotAF/alef-id-node/blob/main/BRAND.md) |
| License | MIT |

## Contents

- [Installation](#installation)
- [Confidential server client](#confidential-server-client)
- [Public client without a secret](#public-client-without-a-secret)
- [Authorization transaction store](#authorization-transaction-store)
- [Token and session helpers](#token-and-session-helpers)
- [Validation behavior](#validation-behavior)
- [Errors](#errors)
- [Example server](#example-server)
- [Verification and live integration status](#verification-and-live-integration-status)
- [License](#license)

## Installation

```sh
npm install @alefdotaf/id-node
```

This package is for Node.js servers. Do not bundle it into browser code. Public clients are supported without a secret; confidential client secrets must remain server-side.

## Confidential server client

```ts
import { AlefIdClient } from '@alefdotaf/id-node';

const issuer = process.env.ALEF_ID_ISSUER;
const clientId = process.env.ALEF_ID_CLIENT_ID;
const clientSecret = process.env.ALEF_ID_CLIENT_SECRET;
const redirectUri = process.env.ALEF_ID_REDIRECT_URI;
if (!issuer || !clientId || !clientSecret || !redirectUri) {
  throw new Error('Missing ALEF ID server configuration');
}

const client = new AlefIdClient({
  issuer,
  clientId,
  clientSecret,
  clientType: 'confidential',
  redirectUri,
  store: applicationAuthorizationStore,
});
```

`applicationAuthorizationStore` must implement the store contract below. Never pass a secret to browser JavaScript or include it in authorization URLs.

In the login route:

```ts
const authorization = await client.createAuthorizationUrl({
  scopes: ['profile', 'email'],
});
// Redirect the user agent to authorization.url. Keep result.state and result.nonce
// server-side when needed; the SDK has already stored the transaction.
response.writeHead(302, { location: authorization.url });
response.end();
```

In the callback route, pass the complete incoming callback URL:

```ts
const callbackUrl = new URL(request.url ?? '/', 'https://alef.af').toString();
const { tokens, claims } = await client.handleCallback(callbackUrl);
```

`handleCallback` validates the exact redirect target, consumes state once, checks transaction expiry, exchanges the code with the stored verifier, and validates the ID token. Establish the application's own server-side session after this succeeds. Do not send `tokens` to JavaScript, put them in URLs, log them, or store them in browser `localStorage`/`sessionStorage`.

## Public client without a secret

```ts
const client = new AlefIdClient({
  issuer: 'https://id.api.alef.af',
  clientId: 'my-public-client',
  clientType: 'public',
  redirectUri: 'https://alef.af/oidc/callback',
  store: applicationAuthorizationStore,
});
```

A public client sends `client_id` and its PKCE verifier, never `client_secret` or a Basic client credential. This is a server-side client for public OAuth clients, not a browser SDK.

## Authorization transaction store

```ts
import type { AuthorizationStateStore, AuthorizationTransaction } from '@alefdotaf/id-node';

export class AuthorizationStore implements AuthorizationStateStore {
  async save(transaction: AuthorizationTransaction): Promise<void> {
    // Persist transaction in the application's server-side store.
  }

  async consume(state: string): Promise<AuthorizationTransaction | undefined> {
    // Atomically read and delete by state. Return undefined when absent/expired.
  }
}
```

`consume` **must be atomic and one-time** to prevent callback replay. Use a shared production store with TTL support when running multiple processes or instances. Transactions contain the PKCE verifier and require the same confidentiality and access controls as other login secrets.

`MemoryAuthorizationStore` is provided for tests and single-process local evaluation only:

```ts
import { MemoryAuthorizationStore } from '@alefdotaf/id-node';
const store = new MemoryAuthorizationStore();
```

## Token and session helpers

```ts
const refreshed = await client.refreshToken(tokens.refreshToken!, ['profile']);
const userInfo = await client.getUserInfo(tokens.accessToken, claims.sub);
const introspection = await client.introspectToken(tokens.accessToken, 'access_token');
await client.revokeToken(tokens.refreshToken!, 'refresh_token');

const logoutUrl = await client.createEndSessionUrl({
  postLogoutRedirectUri: 'https://alef.af/signed-out',
  postLogoutRedirectUris: ['https://alef.af/signed-out'],
  state: applicationLogoutState,
});
```

Refresh tokens, revoked tokens, and introspected tokens are sent in form-encoded POST bodies. UserInfo access tokens use only the `Authorization: Bearer` header, and `getUserInfo` requires the validated ID-token subject so a mismatched UserInfo `sub` is rejected. End-session URLs intentionally do not accept or emit `id_token_hint`, because this SDK does not put tokens in URLs. Applications must validate their own post-logout state.

`exchangeAuthorizationCode(code, codeVerifier)` is available for custom orchestration. Prefer `handleCallback`; direct exchange does not validate callback state or the returned ID token. Custom orchestration must consume the stored transaction and call `validateIdToken(idToken, transaction.nonce)` itself.

## Validation behavior

ID-token validation uses maintained `jose` JWT/JWKS implementations. The SDK requires:

- A protected `kid` and an allowed asymmetric signing algorithm advertised by discovery
- A valid signature from the discovered JWKS
- Exact issuer and expected audience, plus `azp` checks for multiple audiences
- Numeric `exp` and `iat`, unexpired tokens, and no future `iat` beyond clock tolerance
- A non-empty subject and exact nonce match
- UserInfo `sub` must exactly match the validated ID-token subject
- Refreshed ID tokens, when returned, are signature- and claim-validated
- Active introspection responses are checked for issuer, audience or `client_id`, and expiry when those claims are present
- Token responses must use the Bearer token type

Optional `maxIdTokenAgeSeconds`, `clockToleranceSeconds`, and `idTokenAlgorithms` settings can tighten validation. HTTPS is mandatory. `allowInsecureHttp: true` is restricted to loopback URLs for local testing; it does not enable insecure remote endpoints.

## Errors

All exported errors extend `AlefIdError` and expose a stable `code`:

- `ConfigurationError`
- `DiscoveryError`
- `NetworkError`
- `ProtocolError`
- `CallbackError`
- `TokenValidationError`
- `OAuthError` (also exposes `status` and a validated `oauthError` code)

Errors do not include token response bodies, client secrets, or token values. The package performs no logging and has no token-persistence API.

## Example server

See [`examples/confidential-server.mjs`](examples/confidential-server.mjs) for a minimal server using environment-based secret configuration. Its memory store is only for local evaluation; replace it with an atomic shared store before deployment.

## Verification and live integration status

```sh
npm ci
npm run typecheck
npm test
npm run test:coverage
npm run build
npm pack
```

Unit and local protocol/security tests use a disposable loopback OIDC provider. **Live integration: NOT RUN.** No live integration success is claimed. Against a deployed ALEF ID environment, configure its issuer and a registered test client through environment variables, run the example server, and manually verify login/callback, replay rejection, refresh, UserInfo, introspection, revocation, and end-session. Use a redirect registered exactly in that environment and set `ALEF_ID_ALLOW_INSECURE_HTTP=true` only when both issuer and redirect are loopback HTTP URLs.

## License

MIT
