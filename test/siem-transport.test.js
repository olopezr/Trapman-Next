import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildPayload, endpointHeaders, SIEM_FORMATS } from '../src/siem/transport.js';

const event = {
  id: 'evt-1',
  occurred_at: '2027-01-01T10:00:00.000Z',
  sensor_id: 'sensor-a',
  source: { ip: '192.0.2.1', user_agent: 'curl' },
  request: { method: 'GET', path: '/actuator/env', status: 404 },
  activity: { blocked: true, authenticated_decoy: false, techniques: [{ id: 'T1190', name: 'exploit public-facing application', confidence: 0.6 }] }
};

test('SIEM adapters expose their supported formats', () => {
  assert.deepEqual(SIEM_FORMATS, ['ecs', 'cef', 'elastic-bulk', 'splunk-hec', 'sentinel-dcr', 'thehive-alert', 'misp-event', 'wazuh-jsonl']);
});

test('Elasticsearch bulk adapter emits action/document NDJSON', () => {
  const lines = buildPayload('elastic-bulk', [event], { index: 'trapman-events' }).trim().split('\n');
  assert.equal(JSON.parse(lines[0]).index._index, 'trapman-events');
  assert.equal(JSON.parse(lines[0]).index._id, 'evt-1');
  assert.equal(JSON.parse(lines[1]).source.ip, '192.0.2.1');
  assert.throws(() => buildPayload('elastic-bulk', [event], { index: '_bad' }), /index/);
});

test('Splunk HEC and Sentinel DCR payloads are valid JSON records', () => {
  const splunk = buildPayload('splunk-hec', [event, event]);
  assert.equal(splunk.trim().split('\n').length, 2);
  assert.equal(JSON.parse(splunk.trim().split('\n')[0]).event.source.ip, '192.0.2.1');
  assert.equal(JSON.parse(buildPayload('sentinel-dcr', [event])).length, 1);
  assert.equal(endpointHeaders('splunk-hec', 'abc').authorization, 'Splunk abc');
  assert.equal(endpointHeaders('sentinel-dcr', 'abc').authorization, 'Bearer abc');
});

test('TheHive and MISP adapters produce one alert or event per observed event', () => {
  const hive = JSON.parse(buildPayload('thehive-alert', [event]));
  assert.equal(hive.source, 'Trapman Next');
  assert.ok(hive.tags.includes('attack:T1190'));
  assert.equal(endpointHeaders('thehive-alert', 'abc').authorization, 'Bearer abc');

  const misp = JSON.parse(buildPayload('misp-event', [event]));
  assert.equal(misp.Event.Attribute[0].to_ids, false);
  assert.equal(endpointHeaders('misp-event', 'abc').authorization, 'abc');
});

test('Wazuh JSONL adapter outputs one JSON object per line', () => {
  const payload = buildPayload('wazuh-jsonl', [event, event]);
  assert.equal(payload.trim().split('\n').length, 2);
  assert.equal(JSON.parse(payload.trim().split('\n')[0]).source.ip, '192.0.2.1');
});
