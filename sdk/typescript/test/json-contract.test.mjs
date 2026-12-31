import assert from 'node:assert/strict';
import { it } from 'node:test';
import { NothingDNSClient, NothingDNSValidationError } from '../dist/index.js';
import { Transport } from '../dist/transport.js';

it('rejects invalid responses before model defaults hide errors', async () => {
  const reply = text => new NothingDNSClient({ fetch: async () => new Response(text) });
  for (const request of [
    reply('null').health(),
    reply('{}').cluster.nodes(),
    reply('{"zones":{}}').zones.list(),
    reply('{"nameservers":[null]}').zones.get('example'),
    reply('{"queries":["bad"]}').metrics.history(),
    reply('{"queries":[1e999]}').metrics.history(),
  ]) await assert.rejects(request, NothingDNSValidationError);
  assert.deepEqual(await reply('{"nodes":null}').cluster.nodes(), []);
});

it('reports lossy conversions before dispatch', async () => {
  const transport = new Transport({ fetch: async () => assert.fail('unexpected request') });
  for (const query of [{ q: '\ud800' }, { limit: Infinity }]) {
    await assert.rejects(transport.get('/', { query }), NothingDNSValidationError);
  }
  await assert.rejects(transport.post('/', { body: [Symbol()] }), NothingDNSValidationError);
});
