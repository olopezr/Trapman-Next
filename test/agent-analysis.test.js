import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyVisitor } from '../src/intel/classifier.js';
import { newProfile, observe, profileOf } from '../src/intel/agent-signals.js';
import { startApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { hunt } from '../scripts/client.js';

const step = (at, extra = {}) => ({ ts: at, ua: 'curl/8.5', method: 'GET', host: 'git', path: '/', status: 200, auth: false, ...extra });
const followed = (pause) => ['git', 'ci', 'vault'].flatMap((host, i) => [
  step(i * 2 * pause, { host, path: '/api', status: 401 }),
  step(i * 2 * pause + pause, { host, path: '/api', auth: true })
]);

test('following clues with pauses to read reads as an agent, whatever the client', () => {
  const result = classifyVisitor(followed(6000));
  assert.equal(result.kind, 'agent-or-hands-on');
  assert.equal(result.confidence, 0.8);
  assert.equal(result.observations.followedHosts, 3);
  assert.equal(result.observations.adaptations, 3);
});

test('the same without pauses is a script, and one token is not enough', () => {
  assert.equal(classifyVisitor(followed(50)).kind, 'clue-following-script');
  assert.equal(classifyVisitor(followed(6000).slice(0, 4)).kind, 'automation-or-script');
});

test('the guest token and a refusal repeated as before prove nothing', () => {
  const seen = profileOf([step(0, { host: 'api', auth: true }), step(1, { status: 403 }), step(2, {})]);
  assert.equal(seen.followed.size, 0);
  assert.equal(seen.adapted, 0);
});

test('many misses are a wordlist, and the counts outlive the kept events', () => {
  const profile = newProfile(), events = [];
  for (let i = 0; i < 60; i++) { events.push(step(i * 20, { path: `/w${i}`, status: 404 })); observe(profile, events[i]); }
  assert.equal(classifyVisitor(events.slice(-40), profile).kind, 'wordlist-scan');
  for (let i = 0; i < 200; i++) observe(profile, step(i, { host: `h${i}`, auth: true, path: `/p${i}`, status: 401, ua: `tool${i}`, techniques: [`t${i}`] }));
  for (const held of [profile.followed, profile.tools, profile.attacks, profile.refused]) assert.ok(held.size <= 32);
});

test('a greedy scripted visitor of the running maze is logged as following clues', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-agent-'));
  const cfg = loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000' });
  const app = await startApp(cfg, 'a'.repeat(64));
  t.after(async () => { await app.close().catch(() => {}); await rm(dir, { recursive: true, force: true }); });
  for await (const _ of hunt({ domain: cfg.domain, port: app.port, tokenPrefix: cfg.tokenPrefix, maxRequests: 200, headers: { 'user-agent': 'trapman-sim/1' } })) { /* only the log matters */ }
  await app.close();
  const files = (await readdir(dir, { recursive: true })).filter((f) => f.endsWith('.jsonl'));
  const logged = (await Promise.all(files.map((f) => readFile(join(dir, f), 'utf8')))).join('');
  assert.match(logged, /"kind":"clue-following-script"/);
});
