import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer, request } from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { severity } from '../src/siem/format.js';
import { startApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { Honeytokens } from '../src/honeytokens.js';
import { mapTechniques } from '../src/intel/attack-map.js';
import { evidenceOf } from '../src/intel/stix.js';
import { eventEnvelope } from '../src/events/envelope.js';

const root = fileURLToPath(new URL('..', import.meta.url));

test('a used token of the maze is severity 8, T1078 and evidence for the blocklist', () => {
  const event = eventEnvelope({ ip: '93.184.216.34', planted: true });
  assert.equal(severity(event), 8);
  assert.equal(evidenceOf(event).honeytoken, true);
  assert.equal(mapTechniques({ path: '/', planted_token: true }).find((t) => t.id === 'T1078')?.confidence, 0.9);
  assert.equal(severity(eventEnvelope({ auth: true })), 3);
});

test('the SIEM forwarder leaves out minor events and sets aside what the receiver refuses', { timeout: 30_000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-refused-'));
  const source = join(dir, 'events.jsonl'), state = join(dir, 'state', 'cursor'), got = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const id = JSON.parse(body).sourceRef;
      got.push(id);
      res.writeHead(id === 'bad' ? 400 : 201, { 'content-type': 'application/json' }).end('{}');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const line = (id, activity = {}) => JSON.stringify({ id, sensor_id: 'local', activity }) + '\n';
  const notable = { planted_token: true };
  await writeFile(source, line('minor') + line('bad', notable) + line('good', notable) + line('also-minor'));
  const child = spawn(process.execPath, ['scripts/siem-forwarder.js'], {
    cwd: root, stdio: 'ignore',
    env: { PATH: process.env.PATH, TRAP_SIEM_FORMAT: 'thehive-alert', TRAP_SIEM_URL: `http://127.0.0.1:${server.address().port}/api/v1/alert`, TRAP_SIEM_TOKEN: 'test', TRAP_SIEM_SOURCE: source, TRAP_SIEM_STATE: state, TRAP_SIEM_INTERVAL_MS: '250' }
  });
  t.after(async () => { child.kill(); server.close(); await rm(dir, { recursive: true, force: true }); });
  const cursor = async () => { try { return JSON.parse(await readFile(state, 'utf8')); } catch { return {}; } };
  for (let i = 0; i < 100 && (await cursor()).lastId !== 'also-minor'; i++) await sleep(100);
  await sleep(600);
  assert.deepEqual(got, ['bad', 'good']);
  assert.equal((await cursor()).lastId, 'also-minor');
  assert.match(await readFile(`${state}.rejected.jsonl`, 'utf8'), /"id":"bad".*HTTP 400/);
});

test('a request with a token of the maze is marked, the guest token and no token are not', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-bait-'));
  const app = await startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0' }), 'b'.repeat(64));
  let closed = false;
  const close = async () => { if (!closed) { closed = true; await app.close(); } };
  t.after(async () => { await close(); await rm(dir, { recursive: true, force: true }); });
  const send = (method, path, host, headers = {}) => new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port: app.port, method, path, headers: { host: `${host}.tarnwick.localhost`, connection: 'close', ...headers } }, (res) => {
      let text = '';
      res.setEncoding('utf8').on('data', (c) => { text += c; }).on('end', () => resolve(text));
    });
    req.on('error', reject);
    req.end();
  });
  const guest = JSON.parse(await send('POST', '/v1/auth/guest', 'api')).access_token;
  await send('GET', '/v1/me', 'api', { authorization: `Bearer ${guest}` });
  await send('GET', '/api/v4/projects', 'git', { authorization: `Bearer ${app.world.cred('git', 'aabbccdd')}` });
  const honey = new Honeytokens('b'.repeat(64)).issue('ci');
  await send('GET', '/', 'git', { authorization: `Basic ${Buffer.from(`deploy:${honey}`).toString('base64')}` });
  await close();
  const events = (await readFile(join(dir, 'events-v1', 'events.jsonl'), 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(events.map((e) => [e.activity.authenticated_decoy, e.activity.planted_token, e.activity.honeytoken_scope]),
    [[false, false, ''], [true, false, ''], [true, true, ''], [false, false, 'ci']]);
  assert.deepEqual(events.map(severity).slice(2), [8, 8]);
});
