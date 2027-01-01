import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCollector } from '../src/federation/collector.js';
import { ReplayStore } from '../src/federation/replay-store.js';
import { signBatch } from '../src/federation/sign.js';

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const close = (server) => new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));

test('collector rejects weak keys before starting', () => {
  assert.throws(() => createCollector({ secret: 'too-short' }), /32-byte/);
  assert.throws(() => signBatch([{ id: 'weak' }], 'too-short'), /32 bytes/);
});

test('collector accepts signed batches and rejects tampering and replay', async () => {
  const received = [];
  const server = createCollector({ secret: 'test-federation-key-0123456789abcdef', onBatch: (events) => received.push(...events) });
  await listen(server);
  try {
    const url = 'http://127.0.0.1:' + server.address().port + '/v1/batches';
    const batch = signBatch([{ id: 'evt-1' }], 'test-federation-key-0123456789abcdef');
    const headers = { 'content-type': 'application/json', 'x-trap-signature': batch.signature };
    const accepted = await fetch(url, { method: 'POST', headers, body: batch.body });
    assert.equal(accepted.status, 202);
    assert.equal(received.length, 1);
    const replay = await fetch(url, { method: 'POST', headers, body: batch.body });
    assert.equal(replay.status, 409);
    const tampered = await fetch(url, { method: 'POST', headers, body: batch.body + ' ' });
    assert.equal(tampered.status, 401);
  } finally {
    await close(server);
  }
});

test('collector replay rejection survives process restart through durable state', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trap-collector-'));
  const file = join(dir, 'replay.json');
  try {
    const batch = signBatch([{ id: 'evt-durable' }], 'persistent-federation-key-0123456789abcdef');
    const headers = { 'content-type': 'application/json', 'x-trap-signature': batch.signature };
    const firstStore = await ReplayStore.open({ file });
    const first = createCollector({ secret: 'persistent-federation-key-0123456789abcdef', replayStore: firstStore });
    await listen(first);
    const url1 = 'http://127.0.0.1:' + first.address().port + '/v1/batches';
    assert.equal((await fetch(url1, { method: 'POST', headers, body: batch.body })).status, 202);
    await close(first);

    const secondStore = await ReplayStore.open({ file });
    const second = createCollector({ secret: 'persistent-federation-key-0123456789abcdef', replayStore: secondStore });
    await listen(second);
    try {
      const url2 = 'http://127.0.0.1:' + second.address().port + '/v1/batches';
      assert.equal((await fetch(url2, { method: 'POST', headers, body: batch.body })).status, 409);
    } finally {
      await close(second);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('collector authenticates each sensor with its own HMAC key and rejects malformed envelopes', async () => {
  const received = [];
  const server = createCollector({
    keys: { 'edge-north': 'north-federation-key-0123456789abcdef', 'edge-south': 'south-federation-key-0123456789abcdef' },
    onBatch: (events) => received.push(...events)
  });
  await listen(server);
  try {
    const url = 'http://127.0.0.1:' + server.address().port + '/v1/batches';
    const batch = signBatch([{ id: 'evt-north', sensor_id: 'edge-north' }], 'north-federation-key-0123456789abcdef', 'edge-north');
    const accepted = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-trap-signature': batch.signature },
      body: batch.body
    });
    assert.equal(accepted.status, 202);
    assert.equal(received[0].sensor_id, 'edge-north');

    const wrongKey = signBatch([{ id: 'evt-bad', sensor_id: 'edge-north' }], 'south-federation-key-0123456789abcdef', 'edge-north');
    const denied = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-trap-signature': wrongKey.signature },
      body: wrongKey.body
    });
    assert.equal(denied.status, 401);

    const malformed = await fetch(url, { method: 'POST', body: 'null' });
    assert.equal(malformed.status, 400);
  } finally {
    await close(server);
  }
});
