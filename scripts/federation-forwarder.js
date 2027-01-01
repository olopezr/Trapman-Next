import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { signBatch } from '../src/federation/sign.js';

const source = process.env.TRAP_FEDERATION_SOURCE || '/data/events-v1/events.jsonl';
const state = process.env.TRAP_FEDERATION_STATE || '/state/cursor';
const endpoint = process.env.TRAP_FEDERATION_URL;
const secret = process.env.TRAP_FEDERATION_SECRET;
const sensorId = process.env.TRAP_SENSOR_ID || process.env.TRAP_FEDERATION_SENSOR_ID || 'local';
const interval = Number(process.env.TRAP_FEDERATION_INTERVAL_MS || 5000);
const batchSize = Math.max(1, Math.min(500, Number(process.env.TRAP_FEDERATION_BATCH_SIZE || 100)));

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

async function once() {
  let cursor = { offset: 0, fingerprint: null };
  try {
    const saved = JSON.parse(await readFile(state, 'utf8'));
    if (Number.isFinite(saved.offset)) cursor = saved;
  } catch (error) {
    if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
  }
  let data;
  try { data = await readFile(source); }
  catch (error) { if (error.code === 'ENOENT') return; throw error; }
  if (data.length > 256 * 1024 * 1024) throw new Error('event spool exceeds the 256 MiB forwarder safety limit');
  const fingerprint = createHash('sha256').update(data.subarray(0, Math.min(4096, data.length))).digest('hex');
  if (cursor.fingerprint && cursor.fingerprint !== fingerprint) cursor.offset = 0;
  if (cursor.offset > data.length || cursor.offset < 0) cursor.offset = 0;
  cursor.fingerprint = fingerprint;

  const remaining = data.subarray(cursor.offset).toString('utf8');
  const lines = remaining.split('\n');
  const entries = [];
  let consumed = 0;
  for (let i = 0; i < lines.length - 1; i++) {
    consumed += Buffer.byteLength(lines[i] + '\n');
    if (!lines[i]) { entries.push({ event: null, nextOffset: cursor.offset + consumed }); continue; }
    const event = JSON.parse(lines[i]);
    if (event.sensor_id && event.sensor_id !== sensorId) throw new Error('event sensor_id does not match configured federation sensor id');
    entries.push({ event: { ...event, sensor_id: sensorId }, nextOffset: cursor.offset + consumed });
  }

  for (let start = 0; start < entries.length; start += batchSize) {
    const group = entries.slice(start, start + batchSize);
    const events = group.filter((entry) => entry.event).map((entry) => entry.event);
    const nextOffset = group.at(-1).nextOffset;
    if (!events.length) { cursor.offset = nextOffset; await saveCursor(cursor); continue; }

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
    cursor.offset = nextOffset;
    await saveCursor(cursor);
  }
}

console.log('Trapman federation forwarder active for sensor=' + sensorId);
for (;;) {
  try { await once(); }
  catch (error) { console.error('federation send failed:', error.message); }
  await new Promise((resolve) => setTimeout(resolve, interval));
}
