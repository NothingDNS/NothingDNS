import { describe, it, expect, beforeEach, vi } from 'vitest';
import { z } from 'zod';
import { api, downloadAuthenticated } from './api';
import { useAuthStore } from '@/stores/authStore';

// Mock fetch globally
const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

beforeEach(() => {
  mockFetch.mockReset();
  useAuthStore.setState({
    token: null,
    username: null,
    role: null,
    isAuthenticated: false,
  });
  // Clean up any leftover blobs
  vi.restoreAllMocks();
});

function mockJsonResponse(data: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(data), {
      status,
      headers: { 'Content-Type': 'application/json' },
    }),
  );
}

function mockNonJsonResponse(status = 200) {
  return Promise.resolve(
    new Response(null, {
      status,
      headers: {},
    }),
  );
}

describe('api() schema validation (C1: server JSON must be narrowed, not cast)', () => {
	// Local minimal schema: proves the mechanism without coupling the test to
	// the exported schemas (which the fix introduces alongside this test).
	const statsSchema = z.object({
		uptime: z.number(),
		queriesPerSec: z.number(),
	});

	it('rejects a {} JSON payload for a stats-shaped call instead of returning undefined fields', async () => {
		mockFetch.mockResolvedValue(mockJsonResponse({}));
		await expect(
			api('GET', '/api/dashboard/stats', undefined, statsSchema),
		).rejects.toThrow(/failed schema validation/);
	});

	it('passes a valid payload through the schema with parsed values', async () => {
		mockFetch.mockResolvedValue(
			mockJsonResponse({ uptime: 60, queriesPerSec: 12.5 }),
		);
		const stats = await api('GET', '/api/dashboard/stats', undefined, statsSchema);
		expect(stats).toEqual({ uptime: 60, queriesPerSec: 12.5 });
	});

	it('rejects a non-JSON 2xx response when a schema is provided (no silent {} as T)', async () => {
		mockFetch.mockResolvedValue(mockNonJsonResponse());
		await expect(
			api('GET', '/api/dashboard/stats', undefined, statsSchema),
		).rejects.toThrow(/failed schema validation/);
	});
});

describe('api()', () => {
  it('sends GET request with correct headers', async () => {
    mockFetch.mockResolvedValue(mockJsonResponse({ status: 'ok' }));
    await api('GET', '/api/v1/health');
    expect(mockFetch).toHaveBeenCalledWith(
      '/api/v1/health',
      expect.objectContaining({
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
        },
      }),
    );
  });

  it('includes Bearer token when authenticated', async () => {
    useAuthStore.getState().setAuth('tok_secret', 'u', 'viewer');
    mockFetch.mockResolvedValue(mockJsonResponse({ status: 'ok' }));
    await api('GET', '/api/v1/status');
    const callHeaders = mockFetch.mock.calls[0][1].headers;
    expect(callHeaders.Authorization).toBe('Bearer tok_secret');
  });

  it('omits Bearer token when not authenticated', async () => {
    mockFetch.mockResolvedValue(mockJsonResponse({ status: 'ok' }));
    await api('GET', '/api/v1/status');
    const callHeaders = mockFetch.mock.calls[0][1].headers;
    expect(callHeaders.Authorization).toBeUndefined();
  });

  it('sends POST with JSON body', async () => {
    mockFetch.mockResolvedValue(mockJsonResponse({ id: 'z_1' }));
    const body = { name: 'example.com' };
    await api('POST', '/api/v1/zones', body);
    expect(mockFetch).toHaveBeenCalledWith(
      '/api/v1/zones',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(body),
      }),
    );
  });

  it('parses successful JSON response', async () => {
    mockFetch.mockResolvedValue(mockJsonResponse({ data: [1, 2, 3] }));
    const result = await api('GET', '/api/v1/zones');
    expect(result).toEqual({ data: [1, 2, 3] });
  });

  it('returns empty object for non-JSON success', async () => {
    mockFetch.mockResolvedValue(mockNonJsonResponse(204));
    const result = await api('DELETE', '/api/v1/zones/x');
    expect(result).toEqual({});
  });

  it('throws on 401 and clears auth', async () => {
    useAuthStore.getState().setAuth('tok_expired', 'u', 'admin');
    mockFetch.mockResolvedValue(mockJsonResponse({ error: 'unauthorized' }, 401));
    await expect(api('GET', '/api/v1/status')).rejects.toThrow('Session expired');
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('extracts error message from response body on 400', async () => {
    mockFetch.mockResolvedValue(mockJsonResponse({ error: 'name is required' }, 400));
    await expect(api('POST', '/api/v1/zones', {})).rejects.toThrow('name is required');
  });

  it('uses fallback message when error response has no recognizable error field', async () => {
    mockFetch.mockResolvedValue(mockJsonResponse({ weird: 'shape' }, 500));
    // HTTP/2 has no statusText, so the fallback is just "HTTP 500: "
    await expect(api('GET', '/api/v1/status')).rejects.toThrow('HTTP 500');
  });

  it('handles non-JSON error response', async () => {
    mockFetch.mockResolvedValue(
      Promise.resolve(
        new Response('Gateway Timeout', {
          status: 502,
          headers: { 'content-type': 'text/plain' },
        }),
      ),
    );
    await expect(api('GET', '/api/v1/status')).rejects.toThrow('HTTP 502');
  });

  it('handles invalid JSON error body (SyntaxError)', async () => {
    mockFetch.mockResolvedValue(
      Promise.resolve(
        new Response('not json {{{', {
          status: 500,
          headers: { 'content-type': 'application/json' },
        }),
      ),
    );
    await expect(api('GET', '/api/v1/status')).rejects.toThrow('HTTP 500');
  });

  it('extracts error message from nested error.message object', async () => {
    mockFetch.mockResolvedValue(
      mockJsonResponse({ error: { message: 'nested msg', code: 'X' } }, 400),
    );
    await expect(api('GET', '/api/v1/status')).rejects.toThrow('nested msg');
  });

  it('extracts error code when no message in nested error object', async () => {
    mockFetch.mockResolvedValue(
      mockJsonResponse({ error: { code: 'CODE_X' } }, 400),
    );
    await expect(api('GET', '/api/v1/status')).rejects.toThrow('CODE_X');
  });

  it('uses top-level message when no error field', async () => {
    mockFetch.mockResolvedValue(
      mockJsonResponse({ message: 'top-level msg' }, 400),
    );
    await expect(api('GET', '/api/v1/status')).rejects.toThrow('top-level msg');
  });

  it('returns empty for non-JSON payload (not an object)', async () => {
    // No content-type, no body — should return {} as T
    mockFetch.mockResolvedValue(
      Promise.resolve(
        new Response(null, { status: 200, headers: {} }),
      ),
    );
    const r = await api('GET', '/api/v1/health');
    expect(r).toEqual({});
  });

  it('aborts requests that hang longer than the 10s timeout', async () => {
    // A stalled upstream must not leave the request pending forever: with
    // the 10s polling pattern every tick would otherwise pile up another
    // permanently in-flight connection. The mock observes the AbortSignal
    // the way real fetch does (reject with AbortError on abort).
    vi.useFakeTimers();
    try {
      mockFetch.mockImplementation(
        (_path: string, init?: RequestInit) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              reject(new DOMException('The operation was aborted.', 'AbortError'));
            });
          }),
      );

      let settled: 'pending' | 'resolved' | 'aborted' = 'pending';
      const result = api('GET', '/api/v1/zones');
      result.then(
        () => {
          settled = 'resolved';
        },
        () => {
          settled = 'aborted';
        },
      );

      await vi.advanceTimersByTimeAsync(10_000);
      expect(settled).toBe('aborted');
    } finally {
      vi.useRealTimers();
    }
  });

  it('resolves normally when the response arrives before the timeout', async () => {
    mockFetch.mockResolvedValueOnce(mockJsonResponse({ ok: true }));
    await expect(api('GET', '/api/v1/zones')).resolves.toEqual({ ok: true });
  });
});

describe('downloadAuthenticated', () => {
  beforeEach(() => {
    // Mock URL.createObjectURL and revokeObjectURL
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn(() => 'blob:http://localhost/test'),
      revokeObjectURL: vi.fn(),
    });
    // Mock document.createElement
    document.body.innerHTML = '';
    // Prevent jsdom's "Not implemented: navigation to another Document"
    // warning when downloadAuthenticated creates and clicks an <a> element.
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  });

  it('triggers download with auth header', async () => {
    useAuthStore.getState().setAuth('tok_dl', 'u', 'admin');
    // Construct the Response from a string, not a Blob: jsdom's Blob lacks
    // .stream() on some Node versions (CI), which throws in the Response
    // constructor. downloadAuthenticated only needs response.blob().
    mockFetch.mockResolvedValue(
      Promise.resolve(
        new Response('zone data', {
          status: 200,
          headers: { 'Content-Type': 'application/octet-stream' },
        }),
      ),
    );

    await downloadAuthenticated('/api/v1/zones/example.com/export', 'example.com.zone');

    // Verify fetch was called with auth
    expect(mockFetch).toHaveBeenCalledWith('/api/v1/zones/example.com/export', {
      headers: expect.objectContaining({ Authorization: 'Bearer tok_dl' }),
    });
  });

  it('throws on failed download', async () => {
    mockFetch.mockResolvedValue(mockJsonResponse({ error: 'not found' }, 404));
    await expect(
      downloadAuthenticated('/api/v1/zones/missing/export', 'missing.zone'),
    ).rejects.toThrow('HTTP 404');
  });

  it('clears the session on 401 like api() does (C2)', async () => {
    useAuthStore.getState().setAuth('tok_dl', 'u', 'admin');
    mockFetch.mockResolvedValue(new Response(null, { status: 401 }));
    await expect(
      downloadAuthenticated('/api/v1/zones/example.com/export', 'example.com.zone'),
    ).rejects.toThrow('Session expired');
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('omits Bearer when not authenticated', async () => {
    mockFetch.mockResolvedValue(
      Promise.resolve(
        new Response('data', {
          status: 200,
          headers: { 'Content-Type': 'application/octet-stream' },
        }),
      ),
    );
    await downloadAuthenticated('/api/v1/file', 'f.txt');
    const headers = mockFetch.mock.calls[0][1].headers;
    expect(headers.Authorization).toBeUndefined();
  });
});

describe('request and response boundaries', () => {
  it('preserves false JSON and accepts a mixed-case media type', async () => {
    mockFetch.mockResolvedValue(new Response('{"ok":true}', {
      headers: { 'Content-Type': 'Application/JSON; charset=utf-8' },
    }));
    expect(await api('POST', '/example', false)).toEqual({ ok: true });
    expect(mockFetch.mock.calls[0][1].body).toBe('false');
  });

  it('skips JSON decoding on 204 and still checks the schema', async () => {
    mockFetch.mockResolvedValue(new Response(null, {
      status: 204, headers: { 'Content-Type': 'application/json' },
    }));
    await expect(api('PUT', '/example')).resolves.toEqual({});
    await expect(api('PUT', '/example', {}, z.object({ id: z.number() }))).rejects.toThrow('schema validation');
  });

  it('keeps the timeout until the body finishes', async () => {
    vi.useFakeTimers();
    try {
      mockFetch.mockImplementation(async (_, { signal }) => ({
        ok: true, status: 200, headers: new Headers({ 'Content-Type': 'application/json' }),
        json: async () => {
          vi.advanceTimersByTime(10_000);
          return { aborted: signal.aborted };
        },
      }));
      expect(await api('GET', '/example')).toEqual({ aborted: true });
    } finally {
      vi.useRealTimers();
    }
  });
});
