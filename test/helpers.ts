import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { once } from 'node:events';
import { generateKeyPair, SignJWT, exportJWK, type CryptoKey } from 'jose';

export interface RecordedRequest {
  method: string;
  path: string;
  headers: IncomingMessage['headers'];
  body: string;
}

export interface IdTokenOptions {
  claims?: Record<string, unknown>;
  kid?: string;
  alg?: string;
  signingKey?: CryptoKey;
}

export class LocalOidcProvider {
  readonly issuer: string;
  readonly requests: RecordedRequest[] = [];
  idTokenOptions: IdTokenOptions = {};
  tokenStatus = 200;
  tokenPayloadOverride: Record<string, unknown> | undefined;
  discoveryPayloadOverride: Record<string, unknown> | undefined;
  userInfoPayload: Record<string, unknown> = { sub: 'user-123', name: 'Test User' };
  introspectionPayload: Record<string, unknown> = {
    active: true,
    sub: 'user-123',
    client_id: 'client-1',
  };
  jwksPayloadOverride: unknown;

  private constructor(
    private readonly server: Server,
    issuer: string,
    private readonly privateKey: CryptoKey,
    private readonly publicJwk: Record<string, unknown>,
  ) {
    this.issuer = issuer;
  }

  static async start(): Promise<LocalOidcProvider> {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const publicJwk = await exportJWK(publicKey);
    publicJwk['kid'] = 'key-1';
    publicJwk['use'] = 'sig';
    publicJwk['alg'] = 'RS256';

    const server = createServer((request, response) => {
      void provider.handle(request, response);
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const address = server.address();
    if (address === null || typeof address === 'string') {
      throw new Error('Local test provider did not bind to a TCP port');
    }
    const provider = new LocalOidcProvider(
      server,
      `http://127.0.0.1:${address.port}`,
      privateKey,
      publicJwk,
    );
    return provider;
  }

  async close(): Promise<void> {
    this.server.close();
    await once(this.server, 'close');
  }

  async issueIdToken(nonce = 'expected-nonce', options: IdTokenOptions = {}): Promise<string> {
    const claims: Record<string, unknown> = {
      iss: this.issuer,
      sub: 'user-123',
      aud: 'client-1',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 300,
      nonce,
      ...options.claims,
    };
    let jwt = new SignJWT(claims).setProtectedHeader({
      alg: options.alg ?? 'RS256',
      ...(options.kid === undefined ? { kid: 'key-1' } : {}),
      ...(options.kid !== undefined ? { kid: options.kid } : {}),
    });
    if (typeof claims['iss'] === 'string') jwt = jwt.setIssuer(claims['iss']);
    if (typeof claims['sub'] === 'string') jwt = jwt.setSubject(claims['sub']);
    if (typeof claims['aud'] === 'string' || Array.isArray(claims['aud'])) {
      jwt = jwt.setAudience(claims['aud'] as string | string[]);
    }
    if (typeof claims['iat'] === 'number') jwt = jwt.setIssuedAt(claims['iat']);
    if (typeof claims['exp'] === 'number') jwt = jwt.setExpirationTime(claims['exp']);
    return jwt.sign(options.signingKey ?? this.privateKey);
  }

  requestsFor(path: string): RecordedRequest[] {
    return this.requests.filter((request) => request.path === path);
  }

  private metadata(): Record<string, unknown> {
    return {
      issuer: this.issuer,
      authorization_endpoint: `${this.issuer}/authorize`,
      token_endpoint: `${this.issuer}/token`,
      userinfo_endpoint: `${this.issuer}/userinfo`,
      jwks_uri: `${this.issuer}/jwks`,
      revocation_endpoint: `${this.issuer}/revoke`,
      introspection_endpoint: `${this.issuer}/introspect`,
      end_session_endpoint: `${this.issuer}/logout`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      code_challenge_methods_supported: ['S256'],
      ...this.discoveryPayloadOverride,
    };
  }

  private async handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const body = await readBody(request);
    const path = new URL(request.url ?? '/', this.issuer).pathname;
    this.requests.push({
      method: request.method ?? '',
      path,
      headers: request.headers,
      body,
    });

    if (path === '/.well-known/openid-configuration') {
      json(response, 200, this.metadata());
      return;
    }
    if (path === '/jwks') {
      if (this.jwksPayloadOverride !== undefined) {
        const payload = this.jwksPayloadOverride;
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(typeof payload === 'string' ? payload : JSON.stringify(payload));
        return;
      }
      json(response, 200, { keys: [this.publicJwk] });
      return;
    }
    if (path === '/token') {
      if (this.tokenStatus !== 200) {
        json(response, this.tokenStatus, {
          error: 'invalid_grant',
          error_description: 'Do not reflect credentials in errors',
        });
        return;
      }
      if (this.tokenPayloadOverride !== undefined) {
        json(response, 200, this.tokenPayloadOverride);
        return;
      }
      const parameters = new URLSearchParams(body);
      const payload: Record<string, unknown> = {
        access_token: 'access-token-sensitive',
        token_type: 'Bearer',
        expires_in: 300,
      };
      if (parameters.get('grant_type') === 'authorization_code') {
        payload['refresh_token'] = 'refresh-token-sensitive';
        payload['id_token'] = await this.issueIdToken(
          parameters.get('expected_nonce') ?? this.expectedNonce,
          this.idTokenOptions,
        );
      }
      json(response, 200, payload);
      return;
    }
    if (path === '/userinfo') {
      json(response, 200, this.userInfoPayload);
      return;
    }
    if (path === '/introspect') {
      json(response, 200, this.introspectionPayload);
      return;
    }
    if (path === '/huge') {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(`{"pad":"${'x'.repeat(1_100_000)}"}`);
      return;
    }
    if (path === '/revoke') {
      json(response, 200, {});
      return;
    }
    if (path === '/redirect') {
      response.writeHead(302, { location: `${this.issuer}/token` });
      response.end();
      return;
    }
    if (path === '/text') {
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end('not JSON');
      return;
    }
    if (path === '/bad-json') {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end('{invalid');
      return;
    }
    if (path === '/array') {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end('[]');
      return;
    }
    json(response, 404, { error: 'not_found' });
  }

  expectedNonce = 'expected-nonce';
}

function json(response: ServerResponse, status: number, payload: Record<string, unknown>): void {
  response.writeHead(status, { 'content-type': 'application/json' });
  response.end(JSON.stringify(payload));
}

async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}
