import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildStixBundle, publicAddress } from '../src/intel/stix.js';

test('STIX 2.1 export keeps public indicators and excludes private and documentation addresses', () => {
  const bundle = buildStixBundle([
    { occurred_at: '2027-01-01T10:00:00.000Z', source: { ip: '93.184.216.34' } },
    { occurred_at: '2027-01-01T10:01:00.000Z', source: { ip: '10.0.0.1' } },
    { occurred_at: '2027-01-01T10:02:00.000Z', source: { ip: '198.51.100.10' } },
    { occurred_at: '2027-01-01T10:03:00.000Z', source: { ip: '127.0.0.1' } }
  ], { now: Date.parse('2027-01-01T10:05:00.000Z') });
  assert.equal(bundle.type, 'bundle');
  assert.equal(bundle.objects[0].type, 'identity');
  assert.equal(bundle.objects.length, 2);
  assert.equal(bundle.objects[1].pattern, "[ipv4-addr:value = '93.184.216.34']");
  assert.equal(bundle.objects[1].confidence, 35);
  assert.equal(bundle.objects[1].indicator_types[0], 'anomalous-activity');
  assert.equal(publicAddress('10.0.0.1'), false);
  assert.equal(publicAddress('100.64.1.1'), false);
  assert.equal(publicAddress('192.88.99.1'), false);
  assert.equal(publicAddress('93.184.216.34'), true);
  assert.equal(publicAddress('2001:db8::1'), false);
  assert.equal(publicAddress('2001:4860:4860::8888'), true);
});
