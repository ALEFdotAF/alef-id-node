export class AlefIdError extends Error {
  override readonly name: string = 'AlefIdError';

  constructor(
    message: string,
    readonly code: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

export class ConfigurationError extends AlefIdError {
  override readonly name = 'ConfigurationError';

  constructor(message: string) {
    super(message, 'configuration_error');
  }
}

export class DiscoveryError extends AlefIdError {
  override readonly name = 'DiscoveryError';

  constructor(message: string, options?: ErrorOptions) {
    super(message, 'discovery_error', options);
  }
}

export class NetworkError extends AlefIdError {
  override readonly name = 'NetworkError';

  constructor(operation: string, options?: ErrorOptions) {
    super(`${operation} failed because the server could not be reached`, 'network_error', options);
  }
}

export class ProtocolError extends AlefIdError {
  override readonly name = 'ProtocolError';

  constructor(message: string) {
    super(message, 'protocol_error');
  }
}

export class CallbackError extends AlefIdError {
  override readonly name = 'CallbackError';

  constructor(message: string) {
    super(message, 'callback_error');
  }
}

export class TokenValidationError extends AlefIdError {
  override readonly name = 'TokenValidationError';

  constructor(message: string, options?: ErrorOptions) {
    super(message, 'token_validation_error', options);
  }
}

export class OAuthError extends AlefIdError {
  override readonly name = 'OAuthError';
  readonly oauthError: string;

  constructor(operation: string, oauthError: unknown, readonly status: number) {
    const safeError =
      typeof oauthError === 'string' && /^[A-Za-z0-9_.-]+$/.test(oauthError)
        ? oauthError
        : 'server_error';
    super(`${operation} failed with OAuth error: ${safeError}`, 'oauth_error');
    this.oauthError = safeError;
  }
}
