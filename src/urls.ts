import { CallbackError, ConfigurationError } from './errors.js';

const loopbackHosts = new Set(['127.0.0.1', 'localhost', '[::1]']);

export function parseSecureUrl(
  value: string,
  name: string,
  allowInsecureHttp: boolean,
  issuer = false,
): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ConfigurationError(`${name} must be an absolute URL`);
  }
  const insecureLoopback = allowInsecureHttp && url.protocol === 'http:' && loopbackHosts.has(url.hostname);
  if (url.protocol !== 'https:' && !insecureLoopback) {
    throw new ConfigurationError(`${name} must use HTTPS`);
  }
  if (url.username !== '' || url.password !== '' || url.hash !== '') {
    throw new ConfigurationError(`${name} must not contain credentials or a fragment`);
  }
  if (issuer && url.search !== '') {
    throw new ConfigurationError(`${name} must not contain a query string`);
  }
  return url;
}

export function parseCallbackUrl(callbackUrl: string, redirectUri: string, issuer: string): URL {
  let callback: URL;
  let redirect: URL;
  try {
    callback = new URL(callbackUrl);
    redirect = new URL(redirectUri);
  } catch {
    throw new CallbackError('Callback URL and redirect URI must be absolute URLs');
  }
  if (callback.hash !== '') {
    throw new CallbackError('Callback URL must not contain a fragment');
  }

  const responseParameters = new Set([
    'code',
    'state',
    'error',
    'error_description',
    'error_uri',
    'iss',
  ]);
  const remaining = new URLSearchParams();
  for (const [key, value] of callback.searchParams) {
    if (!responseParameters.has(key)) remaining.append(key, value);
  }
  const redirectMatches =
    callback.protocol === redirect.protocol &&
    callback.host === redirect.host &&
    callback.pathname === redirect.pathname &&
    callback.username === redirect.username &&
    callback.password === redirect.password &&
    remaining.toString() === redirect.searchParams.toString();
  if (!redirectMatches) {
    throw new CallbackError('Callback URL does not exactly match the configured redirect URI');
  }

  const responseIssuer = singleParameter(callback, 'iss', false);
  if (responseIssuer !== undefined && responseIssuer !== issuer) {
    throw new CallbackError('Callback issuer does not match the discovered issuer');
  }
  return callback;
}

export function singleParameter(url: URL, name: string, required = true): string | undefined {
  const values = url.searchParams.getAll(name);
  if (values.length === 0 && !required) return undefined;
  if (values.length !== 1 || values[0] === '') {
    throw new CallbackError(`Callback must contain exactly one ${name} parameter with a non-empty value`);
  }
  return values[0];
}
