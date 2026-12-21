# Test evidence

The test suite was derived from the server-side confidential/public authorization-code journeys and the package security requirements. No external plan file was supplied.

## RED

`npm test` was run before implementation. All four suites failed to import the missing SDK modules (`src/index.js`, `src/pkce.js`, and `src/store.js`), confirming the tests referenced behavior that did not yet exist.

## GREEN

The implementation was iterated against the same tests. The final local suite covers:

| Guarantee | Test file | Type |
| --- | --- | --- |
| RFC 7636 S256 generation and random values | `test/pkce.test.ts` | Unit |
| Atomic one-time state consumption, expiry, and capacity | `test/store.test.ts` | Unit |
| Discovery, code exchange, refresh, revoke, introspection, UserInfo, and logout | `test/client.test.ts` | Local protocol integration |
| Issuer, audience, `azp`, subject, `kid`, signature, `exp`, `iat`, and nonce rejection | `test/client.test.ts` | Security |
| Exact redirects, duplicate parameters, replay, and transaction expiry | `test/client.test.ts`, `test/security.test.ts` | Security |
| Public-client secret rejection and confidential authentication methods | `test/client.test.ts`, `test/security.test.ts` | Security |
| No console credential output, token URLs, or token persistence surface | `test/security.test.ts` | Security |
| Typed OAuth/protocol errors and malformed response rejection | `test/client.test.ts`, `test/security.test.ts` | Unit/security |

Final results:

- `npm run typecheck`: PASS
- `npm test` / `npm run test:coverage`: 53 tests passed across 4 files
- Coverage: 89.41% statements, 83.63% branches, 98.21% functions, 91.06% lines
- `npm run build`: PASS
- `npm audit --omit=dev --audit-level=high`: 0 vulnerabilities

Packed-artifact verification: `npm pack` produced `alef-id-node-0.1.0.tgz` (38 files, 22.6 kB). A fresh external npm fixture installed the tarball with `npm install --ignore-scripts`; the packaged ESM import, S256 PKCE generation, memory store, and public-client construction passed. The fixture and tarball were temporary verification artifacts.

## Live limitation

Live integration is **NOT RUN**. Loopback test-provider results are not represented as live results, and no live success claim is made. Follow the manual verification procedure in `README.md` when a live environment is available.
