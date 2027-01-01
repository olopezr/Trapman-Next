import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ReplayStore } from '../src/federation/replay-store.js';

test('replay reservation survives restart and can be released after failed persistence', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-replay-'));
  const file = join(dir, 'replay.json');
  try {
    let now = 1_000_000;
    const first = await ReplayStore.open({ file, now: () => now });
    assert.equal(await first.reserve('batch-1'), true);
    assert.equal(await first.reserve('batch-1'), false);

    const restarted = await ReplayStore.open({ file, now: () => now });
    assert.equal(await restarted.reserve('batch-1'), false);
    await restarted.release('batch-1');
    assert.equal(await restarted.reserve('batch-1'), true);

    now += 301_000;
    const expired = await ReplayStore.open({ file, now: () => now });
    assert.equal(await expired.reserve('batch-1'), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('replay store fails closed if its durable state is corrupt', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-replay-corrupt-'));
  const file = join(dir, 'replay.json');
  try {
    const { writeFile } = await import('node:fs/promises');
    await writeFile(file, '{not-json');
    await assert.rejects(ReplayStore.open({ file }), /refusing startup/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
