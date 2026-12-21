import type { JWTPayload } from 'jose';

export type JsonObject = Record<string, unknown>;

export interface AuthorizationTransaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  createdAt: number;
  expiresAt: number;
}

export interface AuthorizationStateStore {
  save(transaction: AuthorizationTransaction): Promise<void>;
  consume(state: string): Promise<AuthorizationTransaction | undefined>;
}

interface BaseClientOptions {
  issuer: string;
  clientId: string;
  redirectUri: string;
  store: AuthorizationStateStore;
  scopes?: readonly string[];
  clientAuthentication?: 'client_secret_basic' | 'client_secret_post';
  postLogoutRedirectUris?: readonly string[];
  transactionTtlSeconds?: number;
  httpTimeoutMs?: number;
  discoveryCacheTtlSeconds?: number;
  clockToleranceSeconds?: number;
  maxIdTokenAgeSeconds?: number;
  idTokenAlgorithms?: readonly string[];
  allowInsecureHttp?: boolean;
}

export interface PublicClientOptions extends BaseClientOptions {
  clientType: 'public';
  clientSecret?: never;
}

export interface ConfidentialClientOptions extends BaseClientOptions {
  clientType: 'confidential';
  clientSecret: string;
}

export type AlefIdClientOptions = PublicClientOptions | ConfidentialClientOptions;

export interface AuthorizationUrlOptions {
  scopes?: readonly string[];
  extraParameters?: Readonly<Record<string, string>>;
  signal?: AbortSignal;
}

export interface AuthorizationRequest {
  url: string;
  state: string;
  nonce: string;
  expiresAt: number;
}

export interface TokenSet {
  accessToken: string;
  tokenType: string;
  expiresIn?: number;
  scope?: string;
  refreshToken?: string;
  idToken?: string;
}

export interface RequestOptions {
  signal?: AbortSignal;
}

export interface AuthorizationCodeResult {
  tokens: TokenSet;
  claims: IdTokenClaims;
}

export type IdTokenClaims = JWTPayload & {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
};

export type TokenTypeHint = 'access_token' | 'refresh_token';

export type IntrospectionResponse = JsonObject & { active: boolean };

export interface EndSessionOptions {
  postLogoutRedirectUri?: string;
  postLogoutRedirectUris?: readonly string[];
  state?: string;
  extraParameters?: Readonly<Record<string, string>>;
  signal?: AbortSignal;
}

export interface DiscoveryMetadata {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  userinfoEndpoint?: string;
  revocationEndpoint?: string;
  introspectionEndpoint?: string;
  endSessionEndpoint?: string;
  tokenEndpointAuthMethodsSupported: readonly string[];
  idTokenSigningAlgValuesSupported: readonly string[];
  codeChallengeMethodsSupported: readonly string[];
}
