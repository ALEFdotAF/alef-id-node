import { fetch, type RequestInit, type Response } from 'undici';
import { NetworkError, OAuthError, ProtocolError } from './errors.js';
import type { JsonObject, RequestOptions } from './types.js';

const maxResponseBytes = 1_048_576;

export interface HttpResponse {
  status: number;
  body: JsonObject;
}

export class HttpClient {
  constructor(private readonly timeoutMs: number) {}

  async getJson(url: string, operation: string, options?: RequestOptions): Promise<JsonObject> {
    return (await this.requestJson(url, operation, { signal: options?.signal ?? null })).body;
  }

  async postForm(
    url: string,
    parameters: URLSearchParams,
    headers: Record<string, string>,
    operation: string,
    options?: RequestOptions,
  ): Promise<HttpResponse> {
    return this.requestJson(url, operation, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
      },
      body: parameters.toString(),
      signal: options?.signal ?? null,
    });
  }

  async sendBearer(
    url: string,
    accessToken: string,
    operation: string,
    options?: RequestOptions,
  ): Promise<JsonObject> {
    return (await this.requestJson(url, operation, {
      method: 'GET',
      headers: { authorization: `Bearer ${accessToken}` },
      signal: options?.signal ?? null,
    })).body;
  }

  async postFormWithoutResponse(
    url: string,
    parameters: URLSearchParams,
    headers: Record<string, string>,
    operation: string,
    options?: RequestOptions,
  ): Promise<void> {
    const response = await this.send(url, operation, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
      },
      body: parameters.toString(),
      signal: options?.signal ?? null,
    });
    if (response.ok) {
      await response.arrayBuffer();
      return;
    }
    const body = await readJson(response, operation);
    throw new OAuthError(operation, body['error'], response.status);
  }

  private async requestJson(url: string, operation: string, init: RequestInit): Promise<HttpResponse> {
    const response = await this.send(url, operation, init);
    const body = await readJson(response, operation);
    if (!response.ok) throw new OAuthError(operation, body['error'], response.status);
    return { status: response.status, body };
  }

  private async send(url: string, operation: string, init: RequestInit): Promise<Response> {
    const timeout = AbortSignal.timeout(this.timeoutMs);
    const signal = init.signal === null || init.signal === undefined
      ? timeout
      : AbortSignal.any([init.signal, timeout]);
    try {
      return await fetch(url, {
        ...init,
        signal,
        redirect: 'error',
        headers: { accept: 'application/json', ...init.headers },
      });
    } catch (error: unknown) {
      throw new NetworkError(operation, { cause: error });
    }
  }
}

async function readJson(response: Response, operation: string): Promise<JsonObject> {
  const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
  if (!contentType.startsWith('application/json') && !contentType.includes('+json')) {
    await response.arrayBuffer();
    throw new ProtocolError(`${operation} returned a non-JSON response`);
  }
  const text = await response.text();
  if (text.length > maxResponseBytes) {
    throw new ProtocolError(`${operation} response exceeded the size limit`);
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new ProtocolError(`${operation} returned malformed JSON`);
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ProtocolError(`${operation} returned a non-object JSON response`);
  }
  return value as JsonObject;
}
