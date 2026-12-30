import assert from 'node:assert/strict';
import { it } from 'node:test';
import { Transport } from '../dist/transport.js';
import { NothingDNSClient, NothingDNSValidationError } from '../dist/index.js';

it('merges existing queries and case-insensitive accept headers', async () => {
  const fetch = async (url, init) => {
    assert.equal(new URL(url).search, '?a=1&b=2');
    assert.equal(new Headers(init.headers).get('accept'), 'text/plain');
    return new Response('{}');
  };
  await new Transport({ fetch, headers: { accept: 'text/plain' } }).get('/x?a=1', { query: { b: 2 } });
});

it('rejects bodies that would disappear or turn numbers into null', async () => {
  const transport = new Transport({ fetch: async () => new Response('{}') });
  for (const body of [Symbol(), { ttl: NaN }, [Infinity]]) {
    await assert.rejects(transport.put('/', { body }), NothingDNSValidationError);
  }
});

it('only sends editable SOA fields', async () => {
  let sent;
  const client = new NothingDNSClient({ fetch: async (_, init) => {
    sent = JSON.parse(init.body);
    return new Response('{}');
  } });
  await client.zones.updateSOA('example.net', { ttl: 0, serial: 3 });
  assert.deepEqual(sent, { ttl: 0 });
});

it('rejects invalid object and row shapes', async () => {
  const client = new NothingDNSClient({ fetch: async () => new Response('[null]') });
  await assert.rejects(client.dashboard.zones(), NothingDNSValidationError);
  await assert.rejects(client.openapiSpec(), NothingDNSValidationError);
});
