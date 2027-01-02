import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDashboard } from '../src/dashboard.js';
import { lastLines } from '../src/events/tail.js';

test('the last lines of a log are read from its end', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-tail-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'log');
  // Lines that cross the borders of the chunks, with characters of two bytes.
  const lines = Array.from({ length: 5000 }, (_, i) => `${i} ${'é'.repeat(100)}`);
  await writeFile(file, lines.join('\n') + '\n');
  assert.deepEqual(await lastLines(file, 3), lines.slice(-3));
  assert.deepEqual(await lastLines(file, 4000), lines.slice(-4000));
  assert.deepEqual(await lastLines(file, 9000), lines);
});

test('correlations come from the log of a collector when there is one', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-correlated-'));
  const own = join(dir, 'events.jsonl'), collected = join(dir, 'collected.jsonl');
  await writeFile(own, '{"id":"own"}\n');
  const server = createDashboard({ access: { allows: () => true }, telemetry: { overview: () => ({}) }, eventSpool: { file: own, stats: () => null }, correlatedFile: collected });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => { server.closeAllConnections(); server.close(); await rm(dir, { recursive: true, force: true }); });
  const get = async (path) => (await fetch(`http://127.0.0.1:${server.address().port}${path}`, { headers: { connection: 'close' } })).json();
  assert.equal((await get('/api/overview')).cross_sensor, false);
  assert.equal((await get('/api/correlations')).summary.groups, 0);
  await writeFile(collected, JSON.stringify({ id: 'a', sensor_id: 'edge', correlation: { group_id: `corr-${'a'.repeat(32)}` } }) + '\n');
  assert.equal((await get('/api/overview')).cross_sensor, true);
  assert.equal((await get('/api/correlations')).summary.groups, 1);
  assert.equal((await get('/api/response-plans')).summary.plans, 1);
});
