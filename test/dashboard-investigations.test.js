import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDashboard } from '../src/dashboard.js';
import { buildCrossSensorView } from '../src/intel/correlation-view.js';
import { buildInvestigationResponsePlans } from '../src/intel/response-plan.js';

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

const correlated = (id, sensor, session, ts, techniques = []) => JSON.stringify({
  ...JSON.parse(record(id, ts, session)), sensor_id: sensor, federation_sensor_id: sensor,
  correlation: { group_id: 'corr-' + 'a'.repeat(32), sensor_count: 2 },
  activity: { techniques: techniques.map((value) => ({ id: value })) },
  source: { ip: '203.0.113.99' }
});

test('cross-sensor view groups pseudonymous evidence without exposing source addresses', () => {
  const view = buildCrossSensorView([
    JSON.parse(correlated('a', 'edge-a', 's-a', 1000, ['T1190'])),
    JSON.parse(correlated('b', 'edge-b', 's-b', 2000, ['T1110']))
  ]);
  assert.equal(view.summary.groups, 1);
  assert.equal(view.investigations[0].sensor_count, 2);
  assert.equal(view.investigations[0].session_count, 2);
  assert.deepEqual(view.investigations[0].evidence, ['T1110', 'T1190']);
  assert.equal(JSON.stringify(view).includes('203.0.113.99'), false);
});

test('authenticated correlation endpoint returns bounded grouped evidence', async (t) => {
  const base = await fixture(t, { content: [correlated('a', 'edge-a', 's-a', 1000), correlated('b', 'edge-b', 's-b', 2000)].join('\n') + '\n' });
  const response = await fetch(base + '/api/correlations?limit=10', { signal: AbortSignal.timeout(10000), headers: { connection: 'close' } });
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.summary.groups, 1);
  assert.equal(result.investigations[0].sensor_count, 2);
});

test('correlation view enforces resource bounds', () => {
  assert.throws(() => buildCrossSensorView([], { maxEvents: 100001 }), /maxEvents/);
  assert.throws(() => buildCrossSensorView([], { maxGroups: 0 }), /maxGroups/);
});

test('response plans prioritise bounded evidence and require human approval', () => {
  const view = buildCrossSensorView([
    ...Array.from({ length: 5 }, (_, i) => ({
      ...JSON.parse(correlated('high-' + i, 'edge-' + (i % 3), 'session-' + i, 1000 + i)),
      sensor_id: 'edge-' + (i % 3)
    }))
  ]);
  const plan = buildInvestigationResponsePlans([{
    ...view.investigations[0], sensor_count: 3, event_count: 5,
    evidence: ['T1190', 'bad-value', 'T1110']
  }]).plans[0];
  assert.equal(plan.priority, 'high');
  assert.equal(plan.approval_required, true);
  assert.deepEqual(plan.automated_actions, []);
  assert.deepEqual(plan.evidence, ['T1110', 'T1190']);
  assert.equal(plan.attribution, 'not-established');
});

test('response plan priorities and output count are deterministic and bounded', () => {
  const groups = [
    { group_id: 'corr-' + 'b'.repeat(32), sensor_count: 2, session_count: 2, event_count: 3, evidence: [], event_ids: [], last_seen: '2027-01-02T00:00:00.000Z' },
    { group_id: 'corr-' + 'a'.repeat(32), sensor_count: 1, session_count: 1, event_count: 1, evidence: [], event_ids: [], last_seen: '2027-01-01T00:00:00.000Z' }
  ];
  const result = buildInvestigationResponsePlans(groups, { maxPlans: 1 });
  assert.equal(result.summary.plans, 1);
  assert.equal(result.plans[0].priority, 'moderate');
  assert.throws(() => buildInvestigationResponsePlans([], { maxPlans: 0 }), /maxPlans/);
});

test('authenticated response-plan endpoint exposes no raw source addresses', async (t) => {
  const base = await fixture(t, { content: [correlated('a', 'edge-a', 's-a', 1000), correlated('b', 'edge-b', 's-b', 2000), correlated('c', 'edge-c', 's-c', 3000)].join('\\n') + '\\n' });
  const response = await fetch(base + '/api/response-plans?limit=10', { signal: AbortSignal.timeout(10000), headers: { connection: 'close' } });
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.equal(body.includes('203.0.113.99'), false);
  const result = JSON.parse(body);
  assert.equal(result.schema, 'trapman.response-plans/v1');
  assert.equal(result.summary.plans, 1);
  assert.equal(result.plans[0].approval_required, true);
});
