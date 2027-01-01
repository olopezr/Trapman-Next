import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDashboard } from '../src/dashboard.js';

async function fixture(t, { known = true, content = '' } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'trap-dashboard-investigations-'));
  const file = join(dir, 'events.jsonl');
  await writeFile(file, content, { mode: 0o600 });
  const server = createDashboard({
    access: { allows: () => known, logout: () => '' },
    telemetry: {}, eventSpool: { file }, capture: null, adapt: null
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  });
  return `http://127.0.0.1:${server.address().port}`;
}
const record = (id, ts, session = 's-1') => JSON.stringify({
  schema: 'trapman.event/v1', id, occurred_at: new Date(ts).toISOString(),
  sensor_id: 'edge-1', session_id: session,
  request: { method: 'GET', host: 'portal.example', path: '/admin', status: 404 },
  visitor: { kind: 'automation-or-script', confidence: 0.8 },
  activity: { techniques: [{ id: 'T1190', name: 'Exploit Public-Facing Application' }] }
});

test('authenticated dashboard returns recent bounded investigation sessions', async (t) => {
  const base = await fixture(t, { content: [record('late', 2000), record('early', 1000), record('other', 3000, 's-2'), '{bad json'].join('\n') + '\n' });
  const response = await fetch(base + '/api/investigations?limit=10', { signal: AbortSignal.timeout(10000), headers: { connection: 'close' } });
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.summary.accepted_events, 3);
  assert.equal(result.summary.malformed_json_lines, 1);
  assert.equal(result.sessions.length, 2);
  assert.equal(result.sessions[0].session_id, 's-2');
  assert.deepEqual(result.sessions[1].events.map((event) => event.id), ['early', 'late']);
});

test('investigation endpoint requires dashboard authentication', async (t) => {
  const base = await fixture(t, { known: false, content: record('one', 1000) + '\n' });
  const response = await fetch(base + '/api/investigations', { signal: AbortSignal.timeout(10000), headers: { connection: 'close' } });
  assert.equal(response.status, 401);
});
