import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildCrossSensorInvestigations } from '../src/intel/cross-sensor.js';

const key = 'cross-sensor-test-secret-0123456789abcdef';
const event = (id, sensor_id, session_id, ip, at) => ({
  schema: 'trapman.event/v1', id, sensor_id, session_id,
  occurred_at: new Date(at).toISOString(), source: { ip }
});

test('groups keyed address matches across sensors without exposing source addresses', () => {
  const result = buildCrossSensorInvestigations([
    event('evt-a', 'edge-a', 's-1', '203.0.113.8', 1_000_000),
    event('evt-b', 'edge-b', 's-2', '203.0.113.8', 1_300_000),
    event('evt-c', 'edge-c', 's-3', '203.0.113.8', 1_500_000),
    event('evt-d', 'edge-a', 's-3', '198.51.100.4', 1_600_000)
  ], { secret: key });
  assert.equal(result.investigations.length, 1);
  const group = result.investigations[0];
  assert.equal(group.sensor_count, 3);
  assert.equal(group.session_count, 3);
  assert.equal(group.confidence, 'moderate');
  assert.ok(group.evidence.includes('observations_within_time_window'));
  assert.equal(JSON.stringify(result).includes('203.0.113.8'), false);
  assert.deepEqual(group.event_ids, ['evt-a', 'evt-b', 'evt-c']);
});

test('does not create cross-sensor group for single sensor or distant observations', () => {
  const result = buildCrossSensorInvestigations([
    event('evt-a', 'edge-a', 's-1', '203.0.113.8', 1_000_000),
    event('evt-b', 'edge-b', 's-2', '203.0.113.8', 4_000_000)
  ], { secret: key, windowMs: 60_000 });
  assert.equal(result.investigations.length, 1);
  assert.equal(result.investigations[0].confidence, 'low');
  assert.ok(result.investigations[0].evidence.includes('observations_outside_time_window'));
});

test('rejects invalid envelopes, ignores invalid addresses and de-duplicates event IDs', () => {
  const result = buildCrossSensorInvestigations([
    event('same', 'edge-a', 's-1', '203.0.113.8', 1_000_000),
    event('same', 'edge-b', 's-2', '203.0.113.8', 1_100_000),
    event('bad-ip', 'edge-b', 's-2', 'not-an-ip', 1_200_000),
    { schema: 'wrong', id: 'bad' }
  ], { secret: key });
  assert.equal(result.summary.duplicate_events, 1);
  assert.equal(result.summary.events_without_valid_source_address, 1);
  assert.equal(result.summary.rejected_events, 1);
  assert.equal(result.investigations.length, 0);
});

test('enforces secret and resource bounds', () => {
  assert.throws(() => buildCrossSensorInvestigations([], { secret: 'short' }), /32 bytes/);
  assert.throws(() => buildCrossSensorInvestigations([], { secret: key, maxEvents: 0 }), /maxEvents/);
});
