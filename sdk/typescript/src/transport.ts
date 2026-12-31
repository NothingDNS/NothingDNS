/**
 * HTTP transport shared by every NothingDNS resource namespace.
 *
 * The transport owns URL construction, the `Authorization` header, query
 * serialisation, JSON encoding, timeouts and the translation of HTTP failures
 * into SDK errors. Resource namespaces only describe *what* to call.
 */

import { NothingDNSApiError, NothingDNSConnectionError, NothingDNSValidationError } from './errors.js';

/** Default server address; matches the server's `server.http` default bind. */
export const DEFAULT_BASE_URL = 'http://localhost:8080';

/** Default per-request timeout, in milliseconds. */
export const DEFAULT_TIMEOUT_MS = 30_000;

/** Options accepted by the {@link Transport} constructor. */
export interface TransportOptions {
  /** Base URL of the server's HTTP listener. */
  baseUrl?: string;
  /** Bearer token to start with — a login JWT or `server.http.auth_token`. */
  token?: string | null;
  /** Per-request timeout in milliseconds. */
  timeoutMs?: number;
  /** Extra headers merged into every request. */
  headers?: Record<string, string>;
  /** Custom `fetch` implementation (proxies, instrumentation, tests). */
  fetch?: typeof globalThis.fetch;
  /** Abort signal applied to every request. */
  signal?: AbortSignal;
}

/** Query parameter values the SDK knows how to serialise. */
export type QueryValue = string | number | boolean | undefined | null;

/** Remove `undefined`/`null` entries so partial updates omit untouched fields. */
export function dropNone<T extends Record<string, unknown>>(payload: T): Partial<T> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(payload)) {
    if (value !== undefined && value !== null) out[key] = value;
  }
  return out as Partial<T>;
}

/** Extract the server's plain acknowledgement `message` from a body. */
export function messageOf(payload: unknown): string {
  if (typeof payload === 'object' && payload !== null && 'message' in payload) {
    const message = (payload as { message?: unknown }).message;
    if (typeof message === 'string') return message;
  }
  return '';
}

/** Percent-encode one path segment (zone names, source ids, usernames). */
export function escapeSegment(value: string | number): string {
  try {
    return encodeURIComponent(String(value));
  } catch (cause) {
    throw new NothingDNSValidationError('Invalid path segment', cause);
  }
}

/** Build a query string, skipping `undefined`/`null` values. */
export function buildQuery(params?: Record<string, QueryValue>): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null) continue;
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new NothingDNSValidationError('Expected a finite query number');
    }
    // URLSearchParams would silently replace an unmatched surrogate.
    if (/[\uD800-\uDFFF]/u.test(key) || /[\uD800-\uDFFF]/u.test(String(value))) {
      throw new NothingDNSValidationError('Invalid Unicode query parameter');
    }
    search.append(key, String(value));
  }
  const rendered = search.toString();
  return rendered ? `?${rendered}` : '';
}

/** HTTP core for one NothingDNS server. */
export class Transport {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private token: string | null;
  private readonly extraHeaders: Record<string, string>;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly signal?: AbortSignal;

  constructor(options: TransportOptions = {}) {
    this.baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
    try {
      // Preserve same-origin relative paths used by browser clients.
      const base = new URL(this.baseUrl, 'http://localhost');
      if (!['http:', 'https:'].includes(base.protocol) || /[?#]/.test(this.baseUrl)) {
        throw new TypeError('Expected HTTP(S) without query or fragment');
      }
    } catch (cause) {
      throw new NothingDNSValidationError('Invalid base URL', cause);
    }
    this.token = options.token ?? null;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs < 0 || this.timeoutMs > 0x7fffffff) {
      throw new NothingDNSValidationError('timeoutMs must be between 0 and 2147483647');
    }
    this.extraHeaders = options.headers ?? {};
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.signal = options.signal;
  }

  /** The bearer token currently sent with requests (or `null`). */
  getToken(): string | null {
    return this.token;
  }

  /**
   * Use `token` for all subsequent requests; `null` goes unauthenticated.
   *
   * Accepts a JWT returned by `auth.login` / `auth.bootstrap` or the static
   * `server.http.auth_token` value from the server config.
   */
  setToken(token: string | null): void {
    this.token = token || null;
  }

  private buildHeaders(): Record<string, string> {
    const headers = { ...this.extraHeaders };
    if (!Object.keys(headers).some(key => key.toLowerCase() === 'accept')) {
      headers.Accept = 'application/json';
    }
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    try {
      new Headers(headers);
    } catch (cause) {
      throw new NothingDNSValidationError('Invalid request headers', cause);
    }
    return headers;
  }

  /**
   * Send one request and decode the response.
   *
   * @param method - HTTP verb.
   * @param path - API path starting with `/`; escape dynamic segments with
   * {@link escapeSegment} before interpolating them.
   * @param options.query - Query parameters; `undefined`/`null` are dropped.
   * @param options.body - JSON request body.
   * @param options.raw - Return the response text instead of decoded JSON
   *   (used by the zone export endpoint, which serves a BIND zone file).
   * @param options.expectJson - Decode a JSON body. Set `false` for endpoints
   *   that answer with a bare acknowledgement.
   * @throws {@link NothingDNSApiError} on a 4xx/5xx response.
   * @throws {@link NothingDNSConnectionError} when the server is unreachable.
   * @throws {@link NothingDNSValidationError} when a 2xx body is not valid JSON.
   */
  async request<T = unknown>(
    method: string,
    path: string,
    options: {
      query?: Record<string, QueryValue>;
      body?: unknown;
      raw?: boolean;
      expectJson?: boolean;
    } = {},
  ): Promise<T> {
    const query = buildQuery(options.query);
    const fragment = path.indexOf('#');
    const prefix = fragment < 0 ? path : path.slice(0, fragment);
    const suffix = fragment < 0 ? '' : path.slice(fragment);
    const join = !prefix.includes('?') ? '?' : /[?&]$/.test(prefix) ? '' : '&';
    const url = this.baseUrl + prefix + (query ? join + query.slice(1) : '') + suffix;
    const headers = this.buildHeaders();
    let body: string | undefined;
    if (options.body !== undefined) {
      try {
        body = JSON.stringify(options.body, (_, value: unknown) => {
          if (typeof value === 'function' || typeof value === 'symbol') {
            throw new TypeError('Value has no JSON representation');
          }
          if (typeof value === 'number' && !Number.isFinite(value)) {
            throw new TypeError('JSON numbers must be finite');
          }
          return value;
        });
        if (body === undefined) throw new TypeError('Body has no JSON representation');
      } catch (cause) {
        throw new NothingDNSValidationError('Could not encode JSON request body', cause);
      }
      if (!Object.keys(headers).some(key => key.toLowerCase() === 'content-type')) {
        headers['Content-Type'] = 'application/json';
      }
    }
    const controller = new AbortController();
    // Node 18 releases before AbortSignal.any need explicit forwarding.
    const cancel = () => controller.abort(this.signal?.reason);
    if (this.signal?.aborted) cancel();
    else this.signal?.addEventListener('abort', cancel, { once: true });
    let timedOut = false;
    const timeout = setTimeout(() => {
      if (!controller.signal.aborted) {
        timedOut = true;
        controller.abort();
      }
    }, this.timeoutMs);

    try {
      let text: string;
      try {
        const response = await this.fetchImpl(url, {
          method,
          headers,
          body,
          signal: controller.signal,
        });
        if (!response.ok) throw await apiErrorFrom(response);
        text = await response.text();
      } catch (cause) {
        if (cause instanceof NothingDNSApiError) throw cause;
        if (timedOut) {
          throw new NothingDNSConnectionError(
            `NothingDNS request to ${url} timed out after ${this.timeoutMs} ms`,
            cause,
          );
        }
        if (this.signal?.aborted) {
          throw new NothingDNSConnectionError(`NothingDNS request to ${url} was cancelled`, cause);
        }
        throw new NothingDNSConnectionError(`Could not reach NothingDNS at ${url}`, cause);
      }

      if (options.raw) return text as unknown as T;
      try {
        return JSON.parse(text, (_, value: unknown) => {
          if (typeof value === 'number' && !Number.isFinite(value)) {
            throw new TypeError('JSON number out of range');
          }
          return value;
        }) as T;
      } catch (cause) {
        if (options.expectJson === false) {
          // "Don't demand JSON": an unparseable acknowledgement body is
          // tolerated and reported as absent.
          return undefined as unknown as T;
        }
        throw new NothingDNSValidationError(
          `NothingDNS returned a non-JSON body for ${method} ${url}: ${truncate(text, 200)}`,
          cause,
        );
      }
    } finally {
      clearTimeout(timeout);
      this.signal?.removeEventListener('abort', cancel);
    }
  }

  get<T = unknown>(path: string, options?: Parameters<Transport['request']>[2]): Promise<T> {
    return this.request<T>('GET', path, options);
  }

  post<T = unknown>(path: string, options?: Parameters<Transport['request']>[2]): Promise<T> {
    return this.request<T>('POST', path, options);
  }

  put<T = unknown>(path: string, options?: Parameters<Transport['request']>[2]): Promise<T> {
    return this.request<T>('PUT', path, options);
  }

  delete<T = unknown>(path: string, options?: Parameters<Transport['request']>[2]): Promise<T> {
    return this.request<T>('DELETE', path, options);
  }
}

/** Build a {@link NothingDNSApiError} from a non-2xx response. */
async function apiErrorFrom(response: Response): Promise<NothingDNSApiError> {
  let payload: Record<string, unknown> = {};
  let message = `HTTP ${response.status}`;
  const text = await response.text().catch(() => '');
  if (text) {
    try {
      const decoded: unknown = JSON.parse(text);
      if (typeof decoded === 'object' && decoded !== null && !Array.isArray(decoded)) {
        payload = decoded as Record<string, unknown>;
        const reported = typeof payload.error === 'string' && payload.error ? payload.error : payload.message;
        if (typeof reported === 'string' && reported) message = reported;
      } else {
        message = truncate(text, 500);
      }
    } catch {
      message = truncate(text, 500);
    }
  }
  return new NothingDNSApiError(response.status, message, payload);
}


function truncate(text: string, limit: number): string {
  if (text.length <= limit) return text;
  const last = text.charCodeAt(limit - 1);
  return text.slice(0, last >= 0xd800 && last <= 0xdbff ? limit - 1 : limit);
}
