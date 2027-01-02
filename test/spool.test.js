import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, stat, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventSpool } from '../src/events/spool.js';

test('event spool writes bounded JSONL records and reports queue drops', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-spool-'));
  try {
    const spool = new EventSpool({ dir, maxBytes: 100, maxQueue: 2 });
    await spool.load();
    assert.equal(spool.push({ id: '1' }), true);
    await spool.writing;
    const saved = await readFile(join(dir, 'events.jsonl'), 'utf8');
    assert.equal(JSON.parse(saved).id, '1');
    assert.equal(spool.push({ payload: 'x'.repeat(200) }), false);
    assert.equal(spool.stats().dropped, 1);
    await spool.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('event spool prunes expired records and rolls oldest records when the byte cap is reached', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-spool-retention-'));
  const now = Date.parse('2027-01-03T00:00:00.000Z');
  const current = { id: 'new', occurred_at: new Date(now - 60_000).toISOString(), visitor: { kind: 'automation-or-script' }, activity: { honeytoken_scope: '', techniques: [{ id: 'T1595', name: 'Active Scanning' }] } };
  const old = { id: 'old', occurred_at: new Date(now - 2 * 86400_000).toISOString(), visitor: { kind: 'unknown' }, activity: { honeytoken_scope: '', techniques: [] } };
  const line = JSON.stringify(current) + '\n';
  try {
    await writeFile(join(dir, 'events.jsonl'), JSON.stringify(old) + '\n' + line, { mode: 0o600 });
    const spool = new EventSpool({ dir, maxBytes: Buffer.byteLength(line), retentionDays: 1, now: () => now });
    await spool.load();
    assert.equal(spool.stats().retainedEvents, 1);
    let saved = await readFile(join(dir, 'events.jsonl'), 'utf8');
    assert.equal(JSON.parse(saved).id, 'new');

    const next = { ...current, id: 'nxt', occurred_at: new Date(now).toISOString() };
    assert.equal(spool.push(next), true);
    await spool.writing;
    saved = await readFile(join(dir, 'events.jsonl'), 'utf8');
    assert.equal(JSON.parse(saved).id, 'nxt');
    assert.ok(Buffer.byteLength(saved) <= Buffer.byteLength(line));
    assert.equal(spool.stats().retainedEvents, 1);
    assert.equal(spool.stats().intelligence.techniques[0].id, 'T1595');
    await spool.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

const record = (id, at = Date.now()) => ({ id: String(id).padStart(4, '0'), occurred_at: new Date(at).toISOString(), activity: {} });
const ids = async (file) => (await readFile(file, 'utf8')).trim().split('\n').map((line) => JSON.parse(line).id);

test('a full event spool is trimmed below its limit, then only appended to', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-spool-full-'));
  const file = join(dir, 'events.jsonl');
  const size = Buffer.byteLength(JSON.stringify(record(0)) + '\n');
  try {
    // More than one chunk, so that lines cross the chunk borders.
    const held = 5000;
    await writeFile(file, Array.from({ length: held }, (_, i) => JSON.stringify(record(i)) + '\n').join(''));
    const spool = await new EventSpool({ dir, maxBytes: held * size }).load();
    const push = async (id) => { spool.push(record(id)); while (spool.writing) await spool.writing; };
    const before = (await stat(file)).ino;
    await push(held);
    const trimmed = (await stat(file)).ino;
    assert.notEqual(trimmed, before);
    assert.equal(spool.stats().retainedEvents, Math.floor(held * 0.9) + 1);
    for (let i = 1; i <= 20; i++) await push(held + i);
    assert.equal((await stat(file)).ino, trimmed, 'no rewrite while there is room');
    const kept = await ids(file);
    assert.equal(kept.length, spool.stats().retainedEvents);
    assert.equal(kept[0], '0500');
    assert.equal(kept.at(-1), '5020');
    assert.equal(spool.stats().bytes, (await stat(file)).size);
    await spool.close();
    assert.equal((await stat(file)).ino, trimmed, 'closing rewrites nothing either');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('expired events are removed in batches, and a file changed by hand is read again', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-spool-idle-'));
  const file = join(dir, 'events.jsonl');
  let now = Date.parse('2027-01-03T00:00:00.000Z');
  try {
    const spool = await new EventSpool({ dir, retentionDays: 1, now: () => now }).load();
    spool.push(record(1, now)); while (spool.writing) await spool.writing;
    const first = (await stat(file)).ino;
    now += 86400_000 + 60_000;
    await spool.prune();
    assert.equal((await stat(file)).ino, first, 'just expired: waits for the next batch');
    now += 3600_000;
    await spool.prune();
    assert.equal(spool.stats().retainedEvents, 0);
    assert.equal(spool.stats().bytes, 0);
    await writeFile(file, JSON.stringify(record(2, now)) + '\nhalf a li');
    now += 60_000;
    await spool.prune();
    assert.deepEqual(await ids(file), ['0002']);
    assert.equal(spool.stats().retainedEvents, 1);
    await spool.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
