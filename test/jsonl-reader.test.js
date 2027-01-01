import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, appendFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openJsonlSnapshot } from '../src/events/jsonl-reader.js';

test('JSONL snapshot fingerprint remains stable for small append-only files and skips partial last lines', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-jsonl-reader-'));
  const file = join(dir, 'events.jsonl');
  const first = JSON.stringify({ id: 'one' }) + '\n';
  const partial = JSON.stringify({ id: 'two' }).slice(0, -1);
  try {
    await writeFile(file, first + partial);
    const firstSnapshot = await openJsonlSnapshot(file);
    const firstFingerprint = firstSnapshot.fingerprint;
    const records = [];
    for await (const record of firstSnapshot.lines(0)) records.push(record);
    assert.deepEqual(records.map((record) => record.line), ['{"id":"one"}']);
    assert.equal(records[0].offset, Buffer.byteLength(first));
    await firstSnapshot.close();

    await appendFile(file, '"}\n');
    const secondSnapshot = await openJsonlSnapshot(file);
    assert.equal(secondSnapshot.fingerprint, firstFingerprint);
    const appended = [];
    for await (const record of secondSnapshot.lines(records[0].offset)) appended.push(record);
    assert.deepEqual(appended.map((record) => JSON.parse(record.line).id), ['two']);
    await secondSnapshot.close();

    await writeFile(file, JSON.stringify({ id: 'rotated' }) + '\n');
    const rotated = await openJsonlSnapshot(file);
    assert.notEqual(rotated.fingerprint, firstFingerprint);
    await rotated.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
