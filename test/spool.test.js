import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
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

    const next = { ...current, id: 'next', occurred_at: new Date(now).toISOString() };
    assert.equal(spool.push(next), true);
    await spool.writing;
    saved = await readFile(join(dir, 'events.jsonl'), 'utf8');
    assert.equal(JSON.parse(saved).id, 'next');
    assert.ok(Buffer.byteLength(saved) <= Buffer.byteLength(line));
    assert.equal(spool.stats().retainedEvents, 1);
    assert.equal(spool.stats().intelligence.techniques[0].id, 'T1595');
    await spool.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
