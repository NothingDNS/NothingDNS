import assert from 'node:assert/strict';
import { it } from 'node:test';
import { Transport } from '../dist/transport.js';
import { NothingDNSConnectionError, NothingDNSValidationError } from '../dist/errors.js';

it('labels JSON writes and respects a caller-supplied media type', async () => {
  for (const headers of [{}, { 'content-type': 'application/custom' }]) {
    const transport = new Transport({
      headers,
      fetch: async (url, init) => {
        const request = new Request(url, init);
        assert.equal(request.headers.get('content-type'), headers['content-type'] ?? 'application/json');
        return new Response('{}');
      },
    });
    await transport.put('/config', { body: { enabled: false } });
  }
});

it('classifies interrupted response bodies as connection failures', async () => {
  const cause = new TypeError('stream interrupted');
  const fetch = async () => ({ ok: true, text: async () => { throw cause; } });
  for (const raw of [false, true]) {
    await assert.rejects(new Transport({ fetch }).get('/data', { raw }),
      error => error instanceof NothingDNSConnectionError && error.cause === cause);
  }
});

it('distinguishes caller cancellation from timeout', async () => {
  const controller = new AbortController();
  controller.abort();
  const fetch = async (_, { signal }) => { signal.throwIfAborted(); };
  const transport = new Transport({ signal: controller.signal, fetch });
  await assert.rejects(transport.get('/status'),
    error => error instanceof NothingDNSConnectionError && /cancelled/.test(error.message));
});

it('requires JSON on reads but permits empty acknowledgements', async () => {
  const transport = new Transport({ fetch: async () => new Response('') });
  await assert.rejects(transport.get('/status'), NothingDNSValidationError);
  assert.equal(await transport.post('/reload', { expectJson: false }), undefined);
});

it('reports local JSON serialization errors before sending', async () => {
  const transport = new Transport({ fetch: async () => assert.fail('unexpected request') });
  await assert.rejects(transport.put('/config', { body: { size: 1n } }), NothingDNSValidationError);
});

it('preserves numeric error text from an intermediary', async () => {
  const transport = new Transport({ fetch: async () => new Response('12345', { status: 503 }) });
  await assert.rejects(transport.get('/status'), { statusCode: 503, message: '12345' });
});
