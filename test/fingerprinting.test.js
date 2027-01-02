import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { analyzeSessionBehavior } from '../src/intel/session-behavior.js';
import { eventEnvelope } from '../src/events/envelope.js';
import { buildInvestigationTimeline } from '../src/intel/timeline.js';

const ask = (path, method = 'GET') => ({ ts: 1000, method, path });
const found = (events) => analyzeSessionBehavior(events).findings.find((f) => f.id === 'honeypot-fingerprinting');

test('two different tests of the server make a finding', () => {
  assert.equal(found([ask('/', 'TRACE'), ask('/kq7x2m9fj4wz')]).evidence.distinctProbes, 2);
  assert.equal(found([ask('/HNAP1'), ask('/evox/about'), ask('/does-not-exist-9')]).confidence, 0.7);
});

test('one odd request, repeated or not, is not enough', () => {
  assert.equal(found([ask('/', 'PROPFIND'), ask('/', 'PROPFIND')]), undefined);
  assert.equal(found([ask('/HNAP1'), ask('/login', 'POST')]), undefined);
});

test('ordinary pages and build hashes are not probes', () => {
  assert.equal(found([ask('/'), ask('/administration'), ask('/static/3fa9c1d2e4b5a6f7.js'), ask('/internationalization'), ask('/products2025catalogue'), ask('/sdk/docs')]), undefined);
});

test('the finding reaches the event and the timeline', () => {
  const envelope = eventEnvelope({ ts: 1000, sid: 's1', method: 'GET', host: 'portal.example', path: '/hnap1', status: 404, findings: ['honeypot-fingerprinting'] });
  assert.deepEqual(envelope.activity.findings, ['honeypot-fingerprinting']);
  assert.deepEqual(buildInvestigationTimeline([envelope]).sessions[0].findings, ['honeypot-fingerprinting']);
});

test('probes against the running maze are marked in its event log', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-probe-'));
  const app = await startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0' }), 'f'.repeat(64));
  t.after(async () => { await app.close().catch(() => {}); await rm(dir, { recursive: true, force: true }); });
  for (const [method, path] of [['TRACE', '/'], ['GET', '/HNAP1']]) {
    await new Promise((resolve, reject) => {
      http.request({ host: '127.0.0.1', port: app.port, method, path, headers: { host: 'tarnwick.localhost', connection: 'close' } }, (res) => res.resume().on('end', resolve)).on('error', reject).end();
    });
  }
  await app.close();
  const files = (await readdir(dir, { recursive: true })).filter((f) => f.endsWith('.jsonl'));
  const logged = (await Promise.all(files.map((f) => readFile(join(dir, f), 'utf8')))).join('');
  assert.match(logged, /"findings":\["honeypot-fingerprinting"\]/);
});
