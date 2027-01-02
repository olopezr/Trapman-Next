import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendFile, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DecoyIngest, parseDecoyLine } from '../src/decoys/ingest.js';
import { startApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';

const line = (extra = {}) => JSON.stringify({ schema: 'trapman.decoy/v1', ts: 1798884000000, service: 'smtp', port: 2525, source: '192.0.2.9', commands: ['EHLO', 'QUIT'], signals: [], ...extra }) + '\n';

test('only known services, real addresses and plain names get in', () => {
  assert.equal(parseDecoyLine(line()).service, 'smtp');
  assert.deepEqual(parseDecoyLine(line({ commands: ['EHLO', '<script>', 7], signals: ['no_input', 'x'] })).commands, ['EHLO']);
  for (const bad of [line({ service: 'web' }), line({ source: 'evil.example' }), line({ ts: 1e300 }), line({ port: '25' }), 'not json', 'x'.repeat(5000)]) {
    assert.equal(parseDecoyLine(bad), null);
  }
});

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-decoys-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'decoys.jsonl'), events = [];
  await writeFile(file, line());
  const ingest = await new DecoyIngest({ file, push: (e) => events.push(e), sessionOf: () => 'sid1', now: () => 0 }).start(60_000);
  t.after(() => ingest.stop());
  return { dir, file, events, ingest };
}

test('new lines become events, across a split write and a rotation', async (t) => {
  const { file, events, ingest } = await fixture(t);
  const next = line({ signals: ['no_input'], commands: [] });
  await appendFile(file, next.slice(0, 20));
  await ingest.poll();
  assert.equal(events.length, 0);
  await appendFile(file, next.slice(20));
  await ingest.poll();
  assert.deepEqual(events[0].activity.findings, ['decoy:no_input']);
  assert.equal(events[0].visitor.kind, 'protocol-probe');
  assert.equal(events[0].session_id, 'sid1');
  await rename(file, `${file}.1`);
  await writeFile(file, line({ service: 'redis', port: 26379, commands: ['AUTH'] }));
  await ingest.poll();
  assert.equal(events[1].request.path, '/redis/AUTH');
  assert.deepEqual(events[1].activity.decoy, { service: 'redis', port: 26379, commands: ['AUTH'] });
});

test('repeated sign-ins are brute force, and a scan is capped', async (t) => {
  const { file, events, ingest } = await fixture(t);
  await appendFile(file, line({ commands: ['AUTH'] }).repeat(80));
  await ingest.poll();
  assert.equal(events.length, 60);
  assert.equal(ingest.limited, 20);
  assert.deepEqual(events[0].activity.techniques.map((x) => x.id), ['T1595']);
  assert.deepEqual(events[4].activity.techniques.map((x) => x.id), ['T1595', 'T1110']);
});

test('the app puts decoy connections into its event log', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-decoyapp-'));
  const file = join(dir, 'decoys.jsonl');
  const app = await startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_DECOY_LOG: file }), 'd'.repeat(64));
  t.after(async () => { await app.close().catch(() => {}); await rm(dir, { recursive: true, force: true }); });
  await writeFile(file, line());
  await app.close();
  assert.match(await readFile(join(dir, 'events-v1', 'events.jsonl'), 'utf8'), /"kind":"protocol-probe"/);
});
