import { randomUUID } from 'node:crypto';
import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { signBatch } from '../src/federation/sign.js';
import { openJsonlSnapshot } from '../src/events/jsonl-reader.js';
import { parseEvent, resumeOffset } from '../src/events/cursor.js';

const source = process.env.TRAP_FEDERATION_SOURCE || '/data/events-v1/events.jsonl';
const state = process.env.TRAP_FEDERATION_STATE || '/state/cursor';
const endpoint = process.env.TRAP_FEDERATION_URL;
const secret = process.env.TRAP_FEDERATION_SECRET;
const sensorId = process.env.TRAP_SENSOR_ID || process.env.TRAP_FEDERATION_SENSOR_ID || 'local';
const interval = Number(process.env.TRAP_FEDERATION_INTERVAL_MS || 5000);
const batchSize = Math.max(1, Math.min(500, Number(process.env.TRAP_FEDERATION_BATCH_SIZE || 100)));

const MAX_BATCH_BYTES = 768 * 1024;

if (!endpoint || !secret) { console.error('TRAP_FEDERATION_URL and TRAP_FEDERATION_SECRET are required'); process.exit(2); }
if (Buffer.byteLength(secret) < 32) { console.error('TRAP_FEDERATION_SECRET must contain at least 32 bytes'); process.exit(2); }
if (!/^[a-zA-Z0-9._-]{1,80}$/.test(sensorId)) { console.error('TRAP_SENSOR_ID must use 1-80 letters, digits, dot, underscore or hyphen'); process.exit(2); }
if (!Number.isFinite(interval) || interval < 250 || interval > 300_000) { console.error('TRAP_FEDERATION_INTERVAL_MS must be between 250 and 300000'); process.exit(2); }
const url = new URL(endpoint);
if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1', 'federation-collector'].includes(url.hostname)) {
  console.error('Federation endpoint must use HTTPS except for loopback or the Compose collector service');
  process.exit(2);
}
await mkdir(dirname(state), { recursive: true, mode: 0o700 });
await chmod(dirname(state), 0o700);

async function saveCursor(cursor) {
  const temp = state + '.' + randomUUID() + '.tmp';
  try {
    await writeFile(temp, JSON.stringify(cursor), { mode: 0o600 });
    await rename(temp, state);
  } catch (error) {
    await rm(temp, { force: true }).catch(() => {});
    throw error;
  }
}

async function send(events) {
  const batch = signBatch(events, secret, sensorId);
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-trap-signature': batch.signature, accept: 'application/json' },
    body: batch.body,
    signal: AbortSignal.timeout(15_000)
  });
  if (response.status !== 202) {
    const detail = await response.text();
    throw new Error('federation collector returned HTTP ' + response.status + ': ' + detail.slice(0, 300));
  }
}

async function once() {
  let cursor = { offset: 0, fingerprint: null };
  try {
    const saved = JSON.parse(await readFile(state, 'utf8'));
    if (Number.isFinite(saved.offset)) cursor = saved;
  } catch (error) {
    if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
  }

  let snapshot;
  try { snapshot = await openJsonlSnapshot(source); }
  catch (error) { if (error.code === 'ENOENT') return; throw error; }
  try {
    cursor.offset = await resumeOffset(snapshot, cursor);
    cursor.fingerprint = snapshot.fingerprint;

    let events = [], bytes = 0;
    let nextOffset = cursor.offset;
    const flush = async () => {
      await send(events);
      cursor.offset = nextOffset;
      cursor.lastId = events.at(-1).id;
      await saveCursor(cursor);
      events = []; bytes = 0;
    };
    for await (const record of snapshot.lines(cursor.offset)) {
      const event = record.line ? parseEvent(record.line) : null;
      if (record.line && !event) console.error('skipped an unreadable event line');
      if (!event) { nextOffset = record.offset; continue; }
      // Written under another sensor id, before a rename. Not ours to sign, and no reason to stop.
      if (event.sensor_id && event.sensor_id !== sensorId) { console.error('skipped an event of sensor ' + String(event.sensor_id).slice(0, 80)); nextOffset = record.offset; continue; }
      const size = Buffer.byteLength(record.line);
      // The collector takes at most 1 MiB a batch: a larger one would be refused for ever.
      if (events.length && bytes + size > MAX_BATCH_BYTES) await flush();
      nextOffset = record.offset;
      events.push({ ...event, sensor_id: sensorId });
      bytes += size;
      if (events.length >= batchSize) await flush();
    }

    if (events.length) await flush();
    if (nextOffset > cursor.offset) {
      cursor.offset = nextOffset;
      await saveCursor(cursor);
    }
  } finally {
    await snapshot.close();
  }
}

console.log('Trapman federation forwarder active for sensor=' + sensorId);
for (;;) {
  try { await once(); }
  catch (error) { console.error('federation send failed:', error.message); }
  await new Promise((resolve) => setTimeout(resolve, interval));
}
