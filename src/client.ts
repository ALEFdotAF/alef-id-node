import { timingSafeEqual } from 'node:crypto';
import {
  createRemoteJWKSet,
  customFetch,
  decodeProtectedHeader,
  jwtVerify,
  type JWTVerifyOptions,
} from 'jose';
import {
  CallbackError,
  ConfigurationError,
  DiscoveryError,
  OAuthError,
  ProtocolError,
  TokenValidationError,
} from './errors.js';
import { fetchWithResponseLimit, HttpClient } from './http.js';
import { createCodeChallenge, generatePkcePair, generateSecureValue } from './pkce.js';
import type {
  AlefIdClientOptions,
  AuthorizationCodeResult,
  AuthorizationRequest,
  AuthorizationUrlOptions,
  DiscoveryMetadata,
  EndSessionOptions,
  IdTokenClaims,
  IntrospectionResponse,
  JsonObject,
  RequestOptions,
  TokenSet,
  TokenTypeHint,
} from './types.js';
import { parseCallbackUrl, parseSecureUrl, singleParameter } from './urls.js';

const defaultScopes = ['openid'];
const maxTokenLength = 32_768;
const secureAlgorithms = new Set(['RS256', 'PS256', 'ES256', 'ES384', 'EdDSA']);
const authorizationReservedParameters = new Set([
  'client_id',
  'redirect_uri',
  'response_type',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'code_verifier',
  'client_secret',
  'access_token',
  'refresh_token',
  'id_token',
  'id_token_hint',
  'token',
]);
const endSessionReservedParameters = new Set([
  'client_id',
  'post_logout_redirect_uri',
  'state',
  'client_secret',
  'access_token',
  'refresh_token',
  'id_token',
  'id_token_hint',
  'token',
]);

export class AlefIdClient {
  readonly #options: AlefIdClientOptions;
  readonly #clientSecret: string | undefined;
  readonly #http: HttpClient;
  #metadata: { value: DiscoveryMetadata; expiresAt: number } | undefined;
  #discoveryPromise: Promise<DiscoveryMetadata> | undefined;
  #jwks: { uri: string; resolve: ReturnType<typeof createRemoteJWKSet> } | undefined;

  constructor(options: AlefIdClientOptions) {
    assertNonEmpty(options.clientId, 'clientId');
    parseSecureUrl(options.issuer, 'issuer', options.allowInsecureHttp ?? false, true);
    parseSecureUrl(options.redirectUri, 'redirectUri', options.allowInsecureHttp ?? false);
    if (options.clientType === 'confidential') {
      assertNonEmpty(options.clientSecret, 'clientSecret');
    } else if ('clientSecret' in options && options.clientSecret !== undefined) {
      throw new ConfigurationError('A public client must not be configured with a clientSecret');
    }
    validatePositive(options.transactionTtlSeconds ?? 600, 'transactionTtlSeconds');
    validatePositive(options.httpTimeoutMs ?? 10_000, 'httpTimeoutMs');
    validatePositive(options.discoveryCacheTtlSeconds ?? 300, 'discoveryCacheTtlSeconds');
    validateNonNegative(options.clockToleranceSeconds ?? 60, 'clockToleranceSeconds');
    if (options.maxIdTokenAgeSeconds !== undefined) {
      validatePositive(options.maxIdTokenAgeSeconds, 'maxIdTokenAgeSeconds');
    }
    if (options.idTokenAlgorithms?.some((algorithm) => !secureAlgorithms.has(algorithm))) {
      throw new ConfigurationError('ID token algorithms must be asymmetric signing algorithms');
    }
    for (const redirect of options.postLogoutRedirectUris ?? []) {
      parseSecureUrl(redirect, 'postLogoutRedirectUri', options.allowInsecureHttp ?? false);
    }
    this.#options = { ...options };
    this.#clientSecret = options.clientType === 'confidential' ? options.clientSecret : undefined;
    this.#http = new HttpClient(options.httpTimeoutMs ?? 10_000);
  }

  async discover(force = false, options?: RequestOptions): Promise<DiscoveryMetadata> {
    if (!force && this.#metadata !== undefined && this.#metadata.expiresAt > Date.now()) {
      return { ...this.#metadata.value };
    }
    if (!force && this.#discoveryPromise !== undefined) return this.#discoveryPromise;

    this.#discoveryPromise = this.#fetchMetadata(options);
    try {
      const metadata = await this.#discoveryPromise;
      this.#metadata = {
        value: metadata,
        expiresAt: Date.now() + (this.#options.discoveryCacheTtlSeconds ?? 300) * 1000,
      };
      return { ...metadata };
    } finally {
      this.#discoveryPromise = undefined;
    }
  }

  async createAuthorizationUrl(options: AuthorizationUrlOptions = {}): Promise<AuthorizationRequest> {
    const additionalParameters = new URLSearchParams();
    setParameters(additionalParameters, options.extraParameters, authorizationReservedParameters);
    const metadata = await this.discover(false, options);
    if (!metadata.codeChallengeMethodsSupported.includes('S256')) {
      throw new DiscoveryError('The issuer does not advertise required S256 PKCE support');
    }
    const state = generateSecureValue();
    const nonce = generateSecureValue();
    const pkce = generatePkcePair();
    const now = Date.now();
    const expiresAt = now + (this.#options.transactionTtlSeconds ?? 600) * 1000;
    await this.#options.store.save({
      state,
      nonce,
      codeVerifier: pkce.verifier,
      redirectUri: this.#options.redirectUri,
      createdAt: now,
      expiresAt,
    });

    const url = new URL(metadata.authorizationEndpoint);
    for (const [name, value] of additionalParameters) url.searchParams.set(name, value);
    url.searchParams.set('client_id', this.#options.clientId);
    url.searchParams.set('redirect_uri', this.#options.redirectUri);
    url.searchParams.set('response_type', 'code');
    const requestedScopes = options.scopes ?? this.#options.scopes ?? defaultScopes;
    const scopes = ['openid', ...requestedScopes.filter((scope) => scope !== 'openid')];
    url.searchParams.set('scope', scopes.join(' '));
    url.searchParams.set('state', state);
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('code_challenge', pkce.challenge);
    url.searchParams.set('code_challenge_method', pkce.method);
    return { url: url.toString(), state, nonce, expiresAt };
  }

  async handleCallback(callbackUrl: string, options?: RequestOptions): Promise<AuthorizationCodeResult> {
    const metadata = await this.discover(false, options);
    const callback = parseCallbackUrl(callbackUrl, this.#options.redirectUri, metadata.issuer);
    const state = singleParameter(callback, 'state');
    if (state === undefined) throw new CallbackError('Callback state is required');
    const transaction = await this.#options.store.consume(state);
    if (transaction === undefined || transaction.state !== state) {
      throw new CallbackError('Callback state is unknown, mismatched, or already consumed');
    }
    if (transaction.expiresAt <= Date.now() || transaction.createdAt > Date.now()) {
      throw new CallbackError('Authorization transaction has expired');
    }
    if (transaction.redirectUri !== this.#options.redirectUri) {
      throw new CallbackError('Authorization transaction redirect URI does not match');
    }

    const oauthError = singleParameter(callback, 'error', false);
    if (oauthError !== undefined) {
      throw new OAuthError('Authorization callback', oauthError, 400);
    }
    const code = singleParameter(callback, 'code');
    if (code === undefined) throw new CallbackError('Callback authorization code is required');
    createCodeChallenge(transaction.codeVerifier);
    const tokens = await this.exchangeAuthorizationCode(code, transaction.codeVerifier, options);
    if (tokens.idToken === undefined) {
      throw new ProtocolError('Authorization-code token response did not include an ID token');
    }
    const claims = await this.#validateIdToken(tokens.idToken, transaction.nonce, options);
    return { tokens, claims };
  }

  async exchangeAuthorizationCode(
    code: string,
    codeVerifier: string,
    options?: RequestOptions,
  ): Promise<TokenSet> {
    assertTokenValue(code, 'code');
    createCodeChallenge(codeVerifier);
    const parameters = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.#options.redirectUri,
      code_verifier: codeVerifier,
    });
    return this.#tokenRequest(parameters, options);
  }

  async refreshToken(
    refreshToken: string,
    scopes?: readonly string[],
    options?: RequestOptions,
  ): Promise<TokenSet> {
    assertTokenValue(refreshToken, 'refreshToken');
    const parameters = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    });
    if (scopes !== undefined && scopes.length > 0) parameters.set('scope', scopes.join(' '));
    const tokens = await this.#tokenRequest(parameters, options);
    if (tokens.refreshToken === undefined) tokens.refreshToken = refreshToken;
    if (tokens.idToken !== undefined) {
      await this.#validateIdToken(tokens.idToken, undefined, options);
    }
    return tokens;
  }

  async revokeToken(
    token: string,
    tokenTypeHint?: TokenTypeHint,
    options?: RequestOptions,
  ): Promise<void> {
    assertTokenValue(token, 'token');
    const metadata = await this.discover(false, options);
    if (metadata.revocationEndpoint === undefined) {
      throw new DiscoveryError('The issuer does not advertise a revocation endpoint');
    }
    const parameters = new URLSearchParams({ token });
    if (tokenTypeHint !== undefined) parameters.set('token_type_hint', tokenTypeHint);
    const authenticated = this.#authenticate(parameters, metadata);
    await this.#http.postFormWithoutResponse(
      metadata.revocationEndpoint,
      authenticated.parameters,
      authenticated.headers,
      'Token revocation',
      options,
    );
  }

  async introspectToken(
    token: string,
    tokenTypeHint?: TokenTypeHint,
    options?: RequestOptions,
  ): Promise<IntrospectionResponse> {
    assertTokenValue(token, 'token');
    const metadata = await this.discover(false, options);
    if (metadata.introspectionEndpoint === undefined) {
      throw new DiscoveryError('The issuer does not advertise an introspection endpoint');
    }
    const parameters = new URLSearchParams({ token });
    if (tokenTypeHint !== undefined) parameters.set('token_type_hint', tokenTypeHint);
    const authenticated = this.#authenticate(parameters, metadata);
    const response = await this.#http.postForm(
      metadata.introspectionEndpoint,
      authenticated.parameters,
      authenticated.headers,
      'Token introspection',
      options,
    );
    if (typeof response.body['active'] !== 'boolean') {
      throw new ProtocolError('Token introspection response must contain a boolean active claim');
    }
    if (response.body['active'] === true) {
      this.#validateActiveIntrospection(response.body, metadata);
    }
    return response.body as IntrospectionResponse;
  }

  async getUserInfo(
    accessToken: string,
    expectedSubject: string,
    options?: RequestOptions,
  ): Promise<JsonObject> {
    assertTokenValue(accessToken, 'accessToken');
    assertNonEmpty(expectedSubject, 'expectedSubject');
    const metadata = await this.discover(false, options);
    if (metadata.userinfoEndpoint === undefined) {
      throw new DiscoveryError('The issuer does not advertise a UserInfo endpoint');
    }
    const response = await this.#http.sendBearer(
      metadata.userinfoEndpoint,
      accessToken,
      'UserInfo request',
      options,
    );
    if (typeof response['sub'] !== 'string' || response['sub'] === '') {
      throw new ProtocolError('UserInfo response must contain a non-empty sub claim');
    }
    if (!safeEqual(response['sub'], expectedSubject)) {
      throw new TokenValidationError('UserInfo subject does not match the validated ID token subject');
    }
    return response;
  }

  async createEndSessionUrl(options: EndSessionOptions = {}): Promise<string> {
    const additionalParameters = new URLSearchParams();
    setParameters(additionalParameters, options.extraParameters, endSessionReservedParameters);
    const metadata = await this.discover(false, options);
    if (metadata.endSessionEndpoint === undefined) {
      throw new DiscoveryError('The issuer does not advertise an end-session endpoint');
    }
    const url = new URL(metadata.endSessionEndpoint);
    for (const [name, value] of additionalParameters) url.searchParams.set(name, value);
    url.searchParams.set('client_id', this.#options.clientId);
    if (options.postLogoutRedirectUri !== undefined) {
      parseSecureUrl(
        options.postLogoutRedirectUri,
        'postLogoutRedirectUri',
        this.#options.allowInsecureHttp ?? false,
      );
      const allowed = options.postLogoutRedirectUris ?? this.#options.postLogoutRedirectUris ?? [];
      if (!allowed.includes(options.postLogoutRedirectUri)) {
        throw new ConfigurationError('postLogoutRedirectUri must exactly match an allowed redirect URI');
      }
      url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri);
    }
    if (options.state !== undefined) {
      assertNonEmpty(options.state, 'state');
      url.searchParams.set('state', options.state);
    }
    return url.toString();
  }

  async validateIdToken(
    idToken: string,
    expectedNonce: string,
    options?: RequestOptions,
  ): Promise<IdTokenClaims> {
    assertNonEmpty(expectedNonce, 'expectedNonce');
    return this.#validateIdToken(idToken, expectedNonce, options);
  }

  async #validateIdToken(
    idToken: string,
    expectedNonce: string | undefined,
    options?: RequestOptions,
  ): Promise<IdTokenClaims> {
    assertTokenValue(idToken, 'idToken');
    const metadata = await this.discover(false, options);
    let header: ReturnType<typeof decodeProtectedHeader>;
    try {
      header = decodeProtectedHeader(idToken);
    } catch {
      throw new TokenValidationError('ID token protected header is malformed');
    }
    if (typeof header.kid !== 'string' || header.kid === '') {
      throw new TokenValidationError('ID token must contain a non-empty kid header');
    }
    const algorithms = this.#allowedAlgorithms(metadata);
    if (typeof header.alg !== 'string' || !algorithms.includes(header.alg)) {
      throw new TokenValidationError('ID token uses an algorithm that is not allowed');
    }
    if (this.#jwks === undefined || this.#jwks.uri !== metadata.jwksUri) {
      this.#jwks = {
        uri: metadata.jwksUri,
        resolve: createRemoteJWKSet(new URL(metadata.jwksUri), {
          timeoutDuration: this.#options.httpTimeoutMs ?? 10_000,
          cooldownDuration: 30_000,
          cacheMaxAge: 300_000,
          [customFetch]: (url, init) => fetchWithResponseLimit(url, init, 'JWKS request'),
        }),
      };
    }
    const verifyOptions: JWTVerifyOptions = {
      issuer: metadata.issuer,
      audience: this.#options.clientId,
      algorithms: [...algorithms],
      clockTolerance: this.#options.clockToleranceSeconds ?? 60,
      requiredClaims: ['exp', 'iat', 'sub'],
    };
    if (this.#options.maxIdTokenAgeSeconds !== undefined) {
      verifyOptions.maxTokenAge = `${this.#options.maxIdTokenAgeSeconds}s`;
    }
    try {
      const { payload } = await jwtVerify(idToken, this.#jwks.resolve, verifyOptions);
      if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
        throw new TokenValidationError('ID token exp claim must be a number');
      }
      if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) {
        throw new TokenValidationError('ID token iat claim must be a number');
      }
      const futureLimit = Math.floor(Date.now() / 1000) + (this.#options.clockToleranceSeconds ?? 60);
      if (payload.iat > futureLimit) {
        throw new TokenValidationError('ID token iat claim is in the future');
      }
      if (typeof payload.sub !== 'string' || payload.sub === '') {
        throw new TokenValidationError('ID token sub claim must be a non-empty string');
      }
      const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
      if (audiences.length > 1 && payload['azp'] === undefined) {
        throw new TokenValidationError('ID token with multiple audiences must contain azp');
      }
      if (payload['azp'] !== undefined && payload['azp'] !== this.#options.clientId) {
        throw new TokenValidationError('ID token azp claim does not match the client');
      }
      if (expectedNonce !== undefined) {
        if (typeof payload['nonce'] !== 'string' || !safeEqual(payload['nonce'], expectedNonce)) {
          throw new TokenValidationError('ID token nonce does not match the authorization transaction');
        }
      }
      return payload as IdTokenClaims;
    } catch (error: unknown) {
      if (error instanceof TokenValidationError) throw error;
      throw new TokenValidationError('ID token signature or claims validation failed', { cause: error });
    }
  }

  async #fetchMetadata(options?: RequestOptions): Promise<DiscoveryMetadata> {
    const issuer = parseSecureUrl(
      this.#options.issuer,
      'issuer',
      this.#options.allowInsecureHttp ?? false,
      true,
    );
    const discoveryUrl = new URL(issuer.toString());
    discoveryUrl.pathname = `${discoveryUrl.pathname.replace(/\/$/, '')}/.well-known/openid-configuration`;
    const body = await this.#http.getJson(discoveryUrl.toString(), 'OIDC discovery', options);
    if (body['issuer'] !== this.#options.issuer) {
      throw new DiscoveryError('Discovered issuer does not exactly match the configured issuer');
    }
    const metadata: DiscoveryMetadata = {
      issuer: body['issuer'],
      authorizationEndpoint: requiredEndpoint(body, 'authorization_endpoint', this.#options),
      tokenEndpoint: requiredEndpoint(body, 'token_endpoint', this.#options),
      jwksUri: requiredEndpoint(body, 'jwks_uri', this.#options),
      tokenEndpointAuthMethodsSupported: stringArray(
        body['token_endpoint_auth_methods_supported'],
        'token_endpoint_auth_methods_supported',
        false,
      ),
      idTokenSigningAlgValuesSupported: stringArray(
        body['id_token_signing_alg_values_supported'],
        'id_token_signing_alg_values_supported',
      ),
      codeChallengeMethodsSupported: stringArray(
        body['code_challenge_methods_supported'],
        'code_challenge_methods_supported',
      ),
    };
    for (const [field, target] of [
      ['userinfo_endpoint', 'userinfoEndpoint'],
      ['revocation_endpoint', 'revocationEndpoint'],
      ['introspection_endpoint', 'introspectionEndpoint'],
      ['end_session_endpoint', 'endSessionEndpoint'],
    ] as const) {
      if (body[field] !== undefined) {
        metadata[target] = optionalEndpoint(body, field, this.#options);
      }
    }
    this.#validateAuthentication(metadata);
    this.#allowedAlgorithms(metadata);
    return metadata;
  }

  #validateAuthentication(metadata: DiscoveryMetadata): void {
    if (this.#options.clientType === 'public') {
      if (
        metadata.tokenEndpointAuthMethodsSupported.length > 0 &&
        !metadata.tokenEndpointAuthMethodsSupported.includes('none')
      ) {
        throw new ConfigurationError('The issuer does not advertise public-client token authentication');
      }
      return;
    }
    const method = this.#options.clientAuthentication ?? 'client_secret_basic';
    if (
      metadata.tokenEndpointAuthMethodsSupported.length > 0 &&
      !metadata.tokenEndpointAuthMethodsSupported.includes(method)
    ) {
      throw new ConfigurationError(`The issuer does not support ${method}`);
    }
  }

  #allowedAlgorithms(metadata: DiscoveryMetadata): readonly string[] {
    const configured = this.#options.idTokenAlgorithms;
    const algorithms = (configured ?? [...secureAlgorithms]).filter((algorithm) =>
      metadata.idTokenSigningAlgValuesSupported.includes(algorithm),
    );
    if (algorithms.length === 0) {
      throw new DiscoveryError('No secure ID token signing algorithm is supported by both peers');
    }
    return algorithms;
  }

  async #tokenRequest(parameters: URLSearchParams, options?: RequestOptions): Promise<TokenSet> {
    const metadata = await this.discover(false, options);
    const authenticated = this.#authenticate(parameters, metadata);
    const response = await this.#http.postForm(
      metadata.tokenEndpoint,
      authenticated.parameters,
      authenticated.headers,
      'Token request',
      options,
    );
    return parseTokenSet(response.body);
  }

  #validateActiveIntrospection(body: JsonObject, metadata: DiscoveryMetadata): void {
    if (body['iss'] !== undefined && body['iss'] !== metadata.issuer) {
      throw new TokenValidationError('Introspection issuer does not match the discovered issuer');
    }
    if (body['client_id'] !== undefined && body['client_id'] !== this.#options.clientId) {
      throw new TokenValidationError('Introspection client_id does not match this client');
    }
    if (body['aud'] !== undefined) {
      const audiences = Array.isArray(body['aud']) ? body['aud'] : [body['aud']];
      if (
        audiences.length === 0 ||
        audiences.some((audience) => typeof audience !== 'string' || audience === '') ||
        !audiences.includes(this.#options.clientId)
      ) {
        throw new TokenValidationError('Introspection audience does not include this client');
      }
    }
    if (body['exp'] !== undefined) {
      if (typeof body['exp'] !== 'number' || !Number.isFinite(body['exp'])) {
        throw new ProtocolError('Token introspection exp claim must be a finite number');
      }
      const expiredBefore =
        Math.floor(Date.now() / 1000) - (this.#options.clockToleranceSeconds ?? 60);
      if (body['exp'] <= expiredBefore) {
        throw new TokenValidationError('Introspected token has expired');
      }
    }
  }

  #authenticate(
    parameters: URLSearchParams,
    metadata: DiscoveryMetadata,
  ): { parameters: URLSearchParams; headers: Record<string, string> } {
    this.#validateAuthentication(metadata);
    const body = new URLSearchParams(parameters);
    if (this.#options.clientType === 'public') {
      body.set('client_id', this.#options.clientId);
      return { parameters: body, headers: {} };
    }
    const method = this.#options.clientAuthentication ?? 'client_secret_basic';
    if (method === 'client_secret_post') {
      body.set('client_id', this.#options.clientId);
      body.set('client_secret', this.#clientSecret ?? '');
      return { parameters: body, headers: {} };
    }
    const credentials = `${formComponent(this.#options.clientId)}:${formComponent(this.#clientSecret ?? '')}`;
    return {
      parameters: body,
      headers: { authorization: `Basic ${Buffer.from(credentials, 'utf8').toString('base64')}` },
    };
  }
}

function parseTokenSet(body: JsonObject): TokenSet {
  if (
    typeof body['access_token'] !== 'string' ||
    body['access_token'] === '' ||
    typeof body['token_type'] !== 'string' ||
    body['token_type'] === ''
  ) {
    throw new ProtocolError('Token response must contain non-empty access_token and token_type fields');
  }
  if (body['token_type'].toLowerCase() !== 'bearer') {
    throw new ProtocolError('Token response must use the Bearer token type');
  }
  assertTokenValue(body['access_token'], 'access_token');
  const tokenSet: TokenSet = {
    accessToken: body['access_token'],
    tokenType: 'Bearer',
  };
  if (body['expires_in'] !== undefined) {
    if (typeof body['expires_in'] !== 'number' || !Number.isFinite(body['expires_in']) || body['expires_in'] < 0) {
      throw new ProtocolError('Token response expires_in must be a non-negative number');
    }
    tokenSet.expiresIn = body['expires_in'];
  }
  for (const [field, target] of [
    ['scope', 'scope'],
    ['refresh_token', 'refreshToken'],
    ['id_token', 'idToken'],
  ] as const) {
    if (body[field] !== undefined) {
      if (typeof body[field] !== 'string' || body[field] === '') {
        throw new ProtocolError(`Token response ${field} must be a non-empty string`);
      }
      if (field !== 'scope') assertTokenValue(body[field], field);
      tokenSet[target] = body[field];
    }
  }
  return tokenSet;
}

function requiredEndpoint(body: JsonObject, field: string, options: AlefIdClientOptions): string {
  if (typeof body[field] !== 'string' || body[field] === '') {
    throw new DiscoveryError(`Discovery metadata is missing ${field}`);
  }
  return parseSecureUrl(body[field], field, options.allowInsecureHttp ?? false).toString();
}

function optionalEndpoint(body: JsonObject, field: string, options: AlefIdClientOptions): string {
  if (typeof body[field] !== 'string' || body[field] === '') {
    throw new DiscoveryError(`Discovery metadata ${field} must be a non-empty URL`);
  }
  return parseSecureUrl(body[field], field, options.allowInsecureHttp ?? false).toString();
}

function stringArray(value: unknown, field: string, required = true): string[] {
  if (value === undefined && !required) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item === '')) {
    throw new DiscoveryError(`Discovery metadata ${field} must be an array of strings`);
  }
  return [...value] as string[];
}

function setParameters(
  target: URLSearchParams,
  extra: Readonly<Record<string, string>> | undefined,
  reserved: ReadonlySet<string>,
): void {
  for (const [name, value] of Object.entries(extra ?? {})) {
    if (reserved.has(name)) throw new ConfigurationError(`Extra parameter ${name} is reserved`);
    target.set(name, value);
  }
}

function formComponent(value: string): string {
  return new URLSearchParams({ value }).toString().slice('value='.length);
}

function safeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left, 'utf8');
  const rightBuffer = Buffer.from(right, 'utf8');
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function assertNonEmpty(value: string, name: string): void {
  if (typeof value !== 'string' || value.length === 0) {
    throw new ConfigurationError(`${name} must be a non-empty string`);
  }
}

function assertTokenValue(value: string, name: string): void {
  assertNonEmpty(value, name);
  if (value.length > maxTokenLength || /[\u0000-\u0020\u007f]/.test(value)) {
    throw new ProtocolError(`${name} is too long or contains invalid characters`);
  }
}

function validatePositive(value: number, name: string): void {
  if (!Number.isFinite(value) || value <= 0) {
    throw new ConfigurationError(`${name} must be greater than zero`);
  }
}

function validateNonNegative(value: number, name: string): void {
  if (!Number.isFinite(value) || value < 0) {
    throw new ConfigurationError(`${name} must not be negative`);
  }
}
