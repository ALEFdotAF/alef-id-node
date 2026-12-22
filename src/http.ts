import { fetch, Response, type RequestInit } from 'undici';
import { NetworkError, OAuthError, ProtocolError } from './errors.js';
import type { JsonObject, RequestOptions } from './types.js';

export const maxResponseBytes = 1_048_576;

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
      await readLimitedBytes(response, operation);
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

export async function fetchWithResponseLimit(
  url: string,
  init: {
    method?: string;
    headers?: RequestInit['headers'] | Headers;
    signal?: AbortSignal | null;
    redirect?: string;
  },
  operation: string,
): Promise<globalThis.Response> {
  const response = await fetch(url, {
    method: init.method ?? 'GET',
    headers: init.headers as NonNullable<RequestInit['headers']>,
    signal: init.signal ?? null,
    redirect: 'error',
  });
  const bytes = await readLimitedBytes(response, operation);
  return new Response(bytes, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

async function readJson(response: Response, operation: string): Promise<JsonObject> {
  const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
  if (!contentType.startsWith('application/json') && !contentType.includes('+json')) {
    await readLimitedBytes(response, operation);
    throw new ProtocolError(`${operation} returned a non-JSON response`);
  }
  const bytes = await readLimitedBytes(response, operation);
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new ProtocolError(`${operation} returned malformed JSON`);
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

async function readLimitedBytes(response: Response, operation: string): Promise<Uint8Array> {
  const contentLength = response.headers.get('content-length');
  if (contentLength !== null && (!/^\d+$/.test(contentLength) || Number(contentLength) > maxResponseBytes)) {
    await cancelBody(response);
    throw new ProtocolError(`${operation} response exceeded the size limit`);
  }
  if (response.body === null) return new Uint8Array();

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxResponseBytes) {
        await reader.cancel();
        throw new ProtocolError(`${operation} response exceeded the size limit`);
      }
      chunks.push(value);
    }
  } catch (error: unknown) {
    if (error instanceof ProtocolError) throw error;
    await reader.cancel().catch(() => undefined);
    throw error;
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function cancelBody(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}
