import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { allowList, buildBlocklist } from '../src/intel/blocklist.js';
import { buildStixBundle } from '../src/intel/stix.js';

const now = Date.parse('2027-01-10T00:00:00.000Z');
const attack = [{ id: 'T1190', confidence: 0.75 }];
const event = (ip, activity = {}, daysAgo = 1) => ({ occurred_at: new Date(now - daysAgo * 86_400_000).toISOString(), source: { ip }, activity });
const addresses = (events, options) => buildBlocklist(events, { now, ...options }).map((entry) => entry.ip).sort();

test('a visit is not enough for the blocklist, repeated attacks or a used credential are', () => {
  const events = [
    event('93.184.216.34'),
    event('93.184.216.35', { techniques: [{ id: 'T1190', confidence: 0.62 }] }),
    event('93.184.216.36', { techniques: attack }), event('93.184.216.36', { techniques: attack }),
    ...[1, 2, 3].map(() => event('93.184.216.37', { techniques: attack })),
    event('::ffff:93.184.216.38', { honeytoken_scope: 'api' }),
    event('10.0.0.5', { honeytoken_scope: 'api' }),
    event('93.184.216.39', { honeytoken_scope: 'api' }, 30),
    event('93.184.216.40', { honeytoken_scope: 'api', decoy: { service: 'dns' } })
  ];
  assert.deepEqual(addresses(events), ['93.184.216.37', '93.184.216.38']);
  assert.deepEqual(addresses(events, { allow: '93.184.216.37, 203.0.113.0/24' }), ['93.184.216.38']);
  assert.throws(() => allowList('93.184.216.0/33'), /not an address/);
  assert.throws(() => allowList('example.com'), /not an address/);
});

test('STIX indicators keep their id between exports, expire and carry their evidence', () => {
  const events = [event('93.184.216.34', { honeytoken_scope: 'api', techniques: [{ id: 'T1078', confidence: 0.92 }] })];
  const indicator = (list) => buildStixBundle(list, { now }).objects[1];
  const first = indicator(events);
  const again = indicator([...events, event('93.184.216.34', {}, 0)]);
  assert.equal(again.id, first.id);
  assert.ok(again.modified > first.modified);
  assert.ok(first.valid_until > first.valid_from);
  assert.equal(first.confidence, 60);
  assert.deepEqual(first.external_references, [{ source_name: 'mitre-attack', external_id: 'T1078' }]);
  assert.match(first.id, /^indicator--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});

test('npm run blocklist writes the list and the reasons, past a broken line', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-block-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const source = join(dir, 'events.jsonl'), out = join(dir, 'blocklist.txt');
  const used = { occurred_at: new Date().toISOString(), source: { ip: '93.184.216.34' }, activity: { honeytoken_scope: 'api' } };
  await writeFile(source, '{"id":"cut\n' + JSON.stringify(used) + '\n');
  execFileSync(process.execPath, ['scripts/blocklist.js', source, out], { cwd: fileURLToPath(new URL('..', import.meta.url)), stdio: 'ignore' });
  assert.equal(await readFile(out, 'utf8'), '93.184.216.34\n');
  assert.equal(JSON.parse(await readFile(out + '.reasons.json', 'utf8'))[0].honeytoken_uses, 1);
});
