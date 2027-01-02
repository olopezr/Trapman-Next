// The findings of the review, one test each. Each one failed before its fix.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { Firewall } from '../src/firewall.js';
import { Adapt } from '../src/adapt.js';
import { Telemetry } from '../src/telemetry.js';
import { Origins } from '../src/origin.js';
import { makeServices } from '../src/services.js';
import { Access } from '../src/access.js';

const SECRET = 'review-fixes-secret-review-fixes-1';
const world = () => makeWorld(makeSeed(SECRET), loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE: 'payments' }));

test('a host chain as deep as a session may hold does not overflow the map', () => {
  const w = world(), t = new Telemetry({ dir: null, maxLogBytes: 1e9, origins: new Origins() });
  // MAX_HOSTS is 3000 per session: the api host plus N named ones is N + 1 hosts.
  const sid = 'abcdef01', N = 2999;
  t.record({ ts: 1e6, sid, ip: '1.2.3.4', method: 'GET', host: 'api', path: '/', status: 200, bytes: 1 });
  for (let i = 1; i <= N; i++) {
    const prev = i === 1 ? 'api' : `h-${i - 1}`;
    t.record({ ts: 1e6 + i * 1000, sid, ip: '1.2.3.4', method: 'GET', host: prev, path: '/', status: 200, bytes: 1, reveals: [`h-${i}`] });
    t.record({ ts: 1e6 + i * 1000 + 500, sid, ip: '1.2.3.4', method: 'GET', host: `h-${i}`, path: '/', status: 200, bytes: 1 });
  }
  const map = t.map(sid);
  assert.equal(map.nodes.length, N + 1);
  assert.equal(Math.max(...map.nodes.map((n) => n.depth)), N);
});

test('a blocked address is not evicted by its own re-block', () => {
  const w = world(), f = new Firewall({ world: w, on: true });
  for (let i = 0; i < 5000; i++) f.blocks({ sid: `s${i}`, label: 'db', techniques: ['SQL injection'], ts: 1e6 });
  assert.equal(f.visitors.size, 5000);
  const oldest = f.visitors.keys().next().value;
  // A new address makes room at the oldest end.
  f.blocks({ sid: 'newcomer', label: 'db', techniques: ['SQL injection'], ts: 1e6 + 5e6 });
  assert.equal(f.visitors.has('newcomer'), true);
  assert.equal(f.visitors.has(oldest), false, 'a new visitor makes room');
  // Re-blocking an address the map still holds must not make room again: it was
  // already there, so nobody else is pushed out. The one in the middle is used, as
  // the oldest would be the record the cap reached anyway.
  const again = 's2500';
  const size = f.visitors.size, survivors = [...f.visitors.keys()].filter((k) => k !== again);
  f.blocks({ sid: again, label: 'db', techniques: ['SQL injection'], ts: 1e6 + 9e6 });
  assert.equal(f.visitors.size, size, 'the map did not lose a record');
  assert.deepEqual([...f.visitors.keys()].filter((k) => k !== again), survivors, 'nobody else was pushed out');
  // It moved to the newest end, so it is no longer the one the cap reaches.
  assert.equal([...f.visitors.keys()].at(-1), again);
});

test('a foreign hostname does not count as one of ours', () => {
  const w = world(), a = new Adapt({ world: w, on: true });
  const base = w.base;
  // A foreign name that is exactly base.length + 1 long beyond "admin" is sliced to
  // "admin" by the old code, which then counted it as one of our own names.
  const foreign = 'admin' + 'x'.repeat(6) + '.evil.example';
  assert.equal(foreign.slice(0, -base.length - 1), 'admin');
  assert.equal(foreign.endsWith(`.${base}`), false);
  a.note({ sid: 'sid1', host: null, name: foreign, ts: 1e6, ip: '1.2.3.4' });
  assert.equal(a.asked.has('admin'), false);
  // Our own name still counts.
  a.note({ sid: 'sid1', host: null, name: `admin.${base}`, ts: 1e6, ip: '1.2.3.4' });
  assert.equal(a.asked.get('admin')?.count, 1);
});

test('the handover lists no wallet or key before the first one', () => {
  const w = world(), handle = makeServices(w, new Adapt({ world: w, on: false }));
  const ctx = (path) => ({ host: w.resolve(w.hostName('www')), path, q: new URLSearchParams(), method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'x', now: w.epoch, reveals: [] });
  // Which word a vault takes is drawn per index, so the name at zero is found by
  // trying the five words: the first real one is served, index zero must not be.
  const listed = [...handle(ctx('/handover/wallets/')).body.matchAll(/href="(metamask-vault-[a-z]+-\d{2}\.json)"/g)].map((m) => m[1]);
  assert.ok(listed.length > 0, 'the wallet list is not empty');
  assert.equal(handle(ctx(`/handover/wallets/${listed[0]}`))?.status, 200);
  for (const word of ['treasury', 'payout', 'reserve', 'fees', 'float'])
    assert.equal(handle(ctx(`/handover/wallets/metamask-vault-${word}-00.json`))?.status, 404, `${word}-00`);
  // A key at zero is named by the system of the world at index zero.
  const key0 = `/handover/keys/${w.system('www', 'pem', 0)}-0.pem`;
  assert.equal(handle(ctx(key0))?.status, 404);
  const keys = [...handle(ctx('/handover/keys/')).body.matchAll(/href="([^"]+\.pem)"/g)].map((m) => m[1]);
  assert.ok(keys.length > 0, 'the key list is not empty');
  assert.equal(handle(ctx(`/handover/keys/${keys[0]}`))?.status, 200);
});

// The rate-limit map keeps 20000 buckets; that case is in review-lru.test.js,
// because flooding the map costs about ten seconds.

test('dashboard cookie check finds a valid cookie among duplicates and whitespace', () => {
  const access = new Access(null), token = access.issue(), now = 1e12;
  const pair = access.login(token, now).split(';')[0];
  const [name] = pair.split('=');
  const expired = access.login(token, now - 40 * 86400000).split(';')[0];
  assert.equal(access.allows(`${name}=stale; ${pair}`, now), true);
  assert.equal(access.allows(`${expired}; ${pair}`, now), true);
  assert.equal(access.allows(` ${pair}`, now), true);
  assert.equal(access.allows(`other=1;\t${pair}`, now), true);
  assert.equal(access.allows(`${expired}; ${name}=bad`, now), false);
  assert.equal(access.allows(null, now), false);
  assert.equal(access.allows(123, now), false);
});
