import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { IncidentStore } from '../src/incidents/store.js';
import { createDashboard } from '../src/dashboard.js';
import { startApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';

async function storeFixture(t, options = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-incidents-'));
  const store = await new IncidentStore({ dir, ...options }).load();
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { dir, store };
}

async function dashboardFixture(t, { known = true, store } = {}) {
  const server = createDashboard({
    access: { allows: () => known, logout: () => '' },
    telemetry: { startRun: async () => ({}) },
    incidentStore: store
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, body) => fetch(base + path, {
    method: 'POST', headers: { origin: base, 'content-type': 'application/json', connection: 'close' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(10000)
  });
  return { base, post };
}

test('incident lifecycle persists bounded, auditable state and decisions', async (t) => {
  const { dir, store } = await storeFixture(t);
  const created = await store.create({ title: 'Cross-sensor probe', summary: 'Analyst review required', severity: 'high', evidence_ids: ['evt-1', 'evt-2'] });
  assert.equal(created.state, 'open');
  assert.equal(created.severity, 'high');
  const investigating = await store.transition(created.id, 'investigating', 'Reviewing sensor evidence');
  assert.equal(investigating.state, 'investigating');
  const decision = await store.decide(created.id, { kind: 'containment-approved', note: 'Approval recorded; execute separately' });
  assert.equal(decision.decisions.at(-1).approved_action, null);
  const contained = await store.transition(created.id, 'contained', 'Containment confirmed by operator');
  const resolved = await store.transition(created.id, 'resolved', 'Monitoring stable');
  assert.equal(resolved.state, 'resolved');
  assert.equal(resolved.audit.length, 5);
  const mode = (await stat(join(dir, 'incidents-v1.json'))).mode & 0o777;
  assert.equal(mode, 0o600);
  const reloaded = await new IncidentStore({ dir }).load();
  assert.equal(reloaded.list()[0].id, created.id);
  assert.equal(reloaded.list()[0].state, 'resolved');
  assert.equal(reloaded.list()[0].decisions.length, 4);
  assert.equal(contained.state, 'contained');
});

test('incident store rejects invalid transitions, fields and capacity overflow', async (t) => {
  const { store } = await storeFixture(t, { maxIncidents: 1 });
  const created = await store.create({ title: 'Valid incident', summary: 'Evidence pending' });
  await assert.rejects(store.transition(created.id, 'resolved', 'skip workflow'), /invalid incident state transition/);
  await assert.rejects(store.create({ title: '', summary: 'Missing title' }), /title and summary/);
  await assert.rejects(store.create({ title: 'Second', summary: 'At capacity' }), /capacity reached/);
  await assert.rejects(store.decide(created.id, { note: '' }), /decision note is required/);
});

test('invalid persisted incident state fails closed', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-incidents-invalid-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, 'incidents-v1.json'), JSON.stringify({ schema: 'wrong', incidents: [] }));
  await assert.rejects(new IncidentStore({ dir }).load(), /invalid schema/);
});

test('authenticated dashboard exposes incident creation, decisions and lifecycle', async (t) => {
  const { store } = await storeFixture(t);
  const { base, post } = await dashboardFixture(t, { store });
  const createdResponse = await post('/api/incidents', { title: 'Credential probing', summary: 'Three sensors report related activity', severity: 'moderate', evidence_ids: ['event-a'] });
  assert.equal(createdResponse.status, 201);
  const created = await createdResponse.json();
  const decisionResponse = await post(`/api/incidents/${created.id}/decisions`, { kind: 'analyst-note', note: 'Validate shared egress before escalation' });
  assert.equal(decisionResponse.status, 200);
  const stateResponse = await post(`/api/incidents/${created.id}/state`, { state: 'investigating', note: 'Analyst accepted investigation' });
  assert.equal(stateResponse.status, 200);
  const listed = await fetch(base + '/api/incidents', { headers: { connection: 'close' }, signal: AbortSignal.timeout(10000) });
  assert.equal(listed.status, 200);
  const incidents = await listed.json();
  assert.equal(incidents.length, 1);
  assert.equal(incidents[0].state, 'investigating');
  assert.equal(incidents[0].audit.length, 3);
});

test('incident endpoints require authentication and same-origin JSON posts', async (t) => {
  const { store } = await storeFixture(t);
  const { base, post } = await dashboardFixture(t, { known: false, store });
  const denied = await fetch(base + '/api/incidents', { headers: { connection: 'close' }, signal: AbortSignal.timeout(10000) });
  assert.equal(denied.status, 401);
  const csrf = await fetch(base + '/api/incidents', {
    method: 'POST', headers: { origin: 'https://attacker.example', 'content-type': 'application/json', connection: 'close' },
    body: JSON.stringify({ title: 'No', summary: 'No' }), signal: AbortSignal.timeout(10000)
  });
  assert.equal(csrf.status, 403);
});

test('the largest allowed incident fits through the API, a larger body is refused', async (t) => {
  const { store } = await storeFixture(t);
  const { post } = await dashboardFixture(t, { store });
  const largest = await post('/api/incidents', { title: 't'.repeat(160), summary: 's'.repeat(2000), evidence_ids: Array.from({ length: 100 }, (_, i) => String(i).padStart(128, 'e')) });
  assert.equal(largest.status, 201);
  const note = await post(`/api/incidents/${(await largest.json()).id}/decisions`, { note: 'n'.repeat(2000) });
  assert.equal(note.status, 200);
  const huge = await post('/api/incidents', { title: 'x', summary: 'x'.repeat(200_000) });
  assert.equal(huge.status, 413);
  assert.equal(store.list().length, 1);
});

test('bad input gets a client error and a readable message', async (t) => {
  const { store } = await storeFixture(t);
  const { base, post } = await dashboardFixture(t, { store });
  const empty = await post('/api/incidents', null);
  assert.equal(empty.status, 400);
  assert.match((await empty.json()).error, /JSON object/);
  assert.equal((await post(`/api/incidents/${'0'.repeat(36)}/decisions`, { note: 'x' })).status, 404);
  for (const limit of ['abc', '1.5', '-3', '9999']) {
    const listed = await fetch(`${base}/api/incidents?limit=${limit}`, { headers: { connection: 'close' }, signal: AbortSignal.timeout(10000) });
    assert.equal(listed.status, 200, limit);
  }
});

test('a failed write changes nothing and is not shown to the client', async (t) => {
  const { dir, store } = await storeFixture(t);
  const created = await store.create({ title: 'Kept', summary: 's' });
  const { post } = await dashboardFixture(t, { store });
  t.mock.method(console, 'error', () => {});
  store.dir = join(dir, 'missing');
  const failedCreate = await post('/api/incidents', { title: 'Ghost', summary: 's' });
  assert.equal(failedCreate.status, 500);
  assert.doesNotMatch(await failedCreate.text(), /ENOENT|trapman-incidents/);
  await assert.rejects(store.transition(created.id, 'investigating', 'n'), /ENOENT/);
  await assert.rejects(store.decide(created.id, { note: 'n' }), /ENOENT/);
  assert.deepEqual(store.list(), [created]);
});

test('a stored incident without timestamps is refused at load', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-incidents-times-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const incident = { id: '0'.repeat(36), title: 't', summary: 's', state: 'open', severity: 'low', evidence_ids: [], decisions: [], audit: [] };
  await writeFile(join(dir, 'incidents-v1.json'), JSON.stringify({ schema: 'trapman.incidents/v1', incidents: [incident] }));
  await assert.rejects(new IncidentStore({ dir }).load(), /invalid incident/);
});

test('an unreadable register switches itself off and leaves the honeypot running', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-incidents-app-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'incidents', 'incidents-v1.json');
  await mkdir(join(dir, 'incidents'));
  await writeFile(file, 'not json');
  t.mock.method(console, 'error', () => {});
  const app = await startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0' }), 's'.repeat(64));
  t.after(() => app.close());
  const token = app.access.issue();
  const cookie = app.access.login(token).split(';')[0];
  const listed = await fetch(`http://127.0.0.1:${app.dashPort}/api/incidents`, { headers: { cookie, connection: 'close' }, signal: AbortSignal.timeout(10000) });
  assert.equal(listed.status, 503);
  assert.equal(await readFile(file, 'utf8'), 'not json');
});
