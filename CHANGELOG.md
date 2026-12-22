# Changelog

All notable changes to `@alefdotaf/id-node` are documented here. This package follows Semantic Versioning.

## 0.1.1 - 2026-12-22

### Fixed

- Bind UserInfo `sub` to the validated ID-token subject.
- Validate refreshed ID tokens and retain the previous refresh token when rotation omits a replacement.
- Reject non-Bearer token responses.
- Reject active introspection results issued for another client, issuer, or an expired token.
- Enforce HTTP and JWKS response size limits while streaming, and refuse JWKS redirects.

## 0.1.0 - 2026-11-29

### Added

- Initial independently installable ESM package for Node.js 20.18.1 and newer.
- Confidential and public authorization-code clients with OIDC discovery.
- Mandatory S256 PKCE and cryptographically random state, nonce, and verifier generation.
- Atomic state/nonce store contract and a single-process memory implementation.
- Exact callback redirect checks and one-time transaction consumption.
- ID-token issuer, audience, authorized-party, signature, `kid`, expiry, issued-at, subject, algorithm, and nonce validation using `jose` remote JWKS.
- Code exchange, refresh, revocation, introspection, UserInfo, and end-session helpers using `undici`.
- Typed errors that omit credentials, token values, and provider response bodies.
- Unit and security tests, strict TypeScript declarations, and secure usage examples.

### Verification status

- Live integration was not run.
