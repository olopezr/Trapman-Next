import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventSpool } from '../src/events/spool.js';

test('event spool aggregates valid classifier confidence and rebuilds it after pruning', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-confidence-'));
  try {
    const spool = new EventSpool({ dir, now: () => 1_800_000_000_000, pruneEveryMs: 1 });
    await spool.load();
    for (const confidence of [0.2, 0.5, 0.7, 0.95, null, 2]) {
      spool.push({ schema: 'trapman.event/v1', occurred_at: new Date(1_800_000_000_000).toISOString(), visitor: { kind: 'test', confidence } });
    }
    await spool.drain();
    const intel = spool.stats().intelligence;
    assert.equal(intel.confidence.samples, 4);
    assert.equal(intel.confidence.average, (0.2 + 0.5 + 0.7 + 0.95) / 4);
    assert.deepEqual(intel.confidence.buckets.map((x) => x.count), [1, 1, 1, 1]);
    await spool.prune();
    assert.equal(spool.stats().intelligence.confidence.samples, 4);
    await spool.close();
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('event spool confidence is null when no valid samples exist', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-confidence-empty-'));
  try {
    const spool = new EventSpool({ dir });
    await spool.load();
    assert.equal(spool.stats().intelligence.confidence.average, null);
    await spool.close();
  } finally { await rm(dir, { recursive: true, force: true }); }
});
