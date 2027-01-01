import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SensorCorrelator } from '../src/intel/correlation.js';

test('cross-sensor correlation persists HMAC fingerprints without storing raw addresses', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-correlation-'));
  const file = join(dir, 'correlation.json');
  try {
    const correlator = await SensorCorrelator.open({ secret: 'correlation-test-key-0123456789abcdef', file, now: () => 1_000_000 });
    const first = correlator.observe({ sensor_id: 'edge-a', occurred_at: new Date(900_000).toISOString(), source: { ip: '203.0.113.17' } });
    const second = correlator.observe({ sensor_id: 'edge-b', occurred_at: new Date(950_000).toISOString(), source: { ip: '203.0.113.17' } });
    assert.equal(first.group_id, second.group_id);
    assert.equal(second.sensor_count, 2);
    await correlator.save();

    const saved = await readFile(file, 'utf8');
    assert.equal(saved.includes('203.0.113.17'), false);

    const restarted = await SensorCorrelator.open({ secret: 'correlation-test-key-0123456789abcdef', file, now: () => 1_000_000 });
    const third = restarted.observe({ sensor_id: 'edge-c', occurred_at: new Date(980_000).toISOString(), source: { ip: '203.0.113.17' } });
    assert.equal(third.group_id, first.group_id);
    assert.equal(third.sensor_count, 3);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('correlator refuses corrupt state and ignores invalid IP values', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-correlation-corrupt-'));
  const file = join(dir, 'correlation.json');
  try {
    const { writeFile } = await import('node:fs/promises');
    await writeFile(file, '{not-json');
    await assert.rejects(SensorCorrelator.open({ secret: 'correlation-test-key-0123456789abcdef', file }), /refusing startup/);
    const clean = new SensorCorrelator({ secret: 'correlation-test-key-0123456789abcdef' });
    assert.equal(clean.observe({ source: { ip: 'not-an-ip' }, sensor_id: 'x' }), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
