import { appendFile, chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import { buildPayload, endpointHeaders, SIEM_FORMATS } from '../src/siem/transport.js';

const source = process.env.TRAP_SIEM_SOURCE || '/data/events-v1/events.jsonl';
const state = process.env.TRAP_SIEM_STATE || '/state/cursor';
const endpoint = process.env.TRAP_SIEM_URL;
const token = process.env.TRAP_SIEM_TOKEN || '';
const format = process.env.TRAP_SIEM_FORMAT || 'ecs';
const wazuhFile = process.env.TRAP_WAZUH_FILE || '/output/trapman.json';
const interval = Number(process.env.TRAP_SIEM_INTERVAL_MS || 5000);
const batchSize = Math.max(1, Math.min(500, Number(process.env.TRAP_SIEM_BATCH_SIZE || 100)));
const index = process.env.TRAP_ELASTIC_INDEX || 'trapman-events';

if (!SIEM_FORMATS.includes(format)) { console.error('TRAP_SIEM_FORMAT must be one of ' + SIEM_FORMATS.join(', ')); process.exit(2); }
if (format !== 'wazuh-jsonl' && !endpoint) { console.error('TRAP_SIEM_URL is required'); process.exit(2); }
if (!Number.isFinite(interval) || interval < 250 || interval > 300_000) { console.error('TRAP_SIEM_INTERVAL_MS must be between 250 and 300000'); process.exit(2); }
if (['splunk-hec', 'elastic-bulk', 'thehive-alert', 'misp-event', 'sentinel-dcr'].includes(format) && !token) {
  console.error('TRAP_SIEM_TOKEN is required for ' + format); process.exit(2);
}
const url = endpoint ? new URL(endpoint) : null;
if (url && url.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1'].includes(url.hostname)) {
  console.error('SIEM endpoint must use HTTPS except on loopback'); process.exit(2);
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

async function send(events, nextOffset, cursor) {
  const payload = buildPayload(format, events, {
    index,
    source: process.env.TRAP_SPLUNK_SOURCE || 'trapman-next',
    sourcetype: process.env.TRAP_SPLUNK_SOURCETYPE || 'trapman:json'
  });
  if (format === 'wazuh-jsonl') {
    await mkdir(dirname(wazuhFile), { recursive: true, mode: 0o750 });
    await appendFile(wazuhFile, payload, { mode: 0o640 });
    await chmod(wazuhFile, 0o640);
  } else {
    const response = await fetch(url, {
      method: 'POST',
      headers: endpointHeaders(format, token),
      body: payload,
      signal: AbortSignal.timeout(15_000)
    });
    const responseText = await response.text();
    if (!response.ok) throw new Error('SIEM collector returned HTTP ' + response.status + ': ' + responseText.slice(0, 300));
    if (['splunk-hec', 'sentinel-dcr'].includes(format) && responseText) {
      try {
        const result = JSON.parse(responseText);
        if (result.code !== undefined && result.code !== 0) throw new Error('SIEM ingestion error code ' + result.code);
      } catch (error) {
        if (error.message.startsWith('SIEM ingestion error')) throw error;
      }
    }
    if (['thehive-alert', 'misp-event'].includes(format) && responseText) {
      try {
        const result = JSON.parse(responseText);
        if (result?.errors || (Array.isArray(result) && result.some((item) => item?.errors))) throw new Error('SIEM API reported ingestion failure');
      } catch (error) {
        if (error.message.includes('ingestion failure')) throw error;
      }
    }
  }
  cursor.offset = nextOffset;
  await saveCursor(cursor);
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

  const rest = data.subarray(cursor.offset).toString('utf8');
  const lines = rest.split('\n');
  const entries = [];
  let consumed = 0;
  for (let i = 0; i < lines.length - 1; i++) {
    const line = lines[i];
    consumed += Buffer.byteLength(line + '\n');
    if (!line) { entries.push({ event: null, nextOffset: cursor.offset + consumed }); continue; }
    entries.push({ event: JSON.parse(line), nextOffset: cursor.offset + consumed });
  }

  const batchMode = ['elastic-bulk', 'splunk-hec', 'sentinel-dcr'].includes(format);
  if (!batchMode) {
    for (const entry of entries) {
      if (!entry.event) { cursor.offset = entry.nextOffset; await saveCursor(cursor); continue; }
      await send([entry.event], entry.nextOffset, cursor);
    }
    return;
  }
  for (let start = 0; start < entries.length; start += batchSize) {
    const group = entries.slice(start, start + batchSize);
    const events = group.filter((entry) => entry.event).map((entry) => entry.event);
    const nextOffset = group.at(-1).nextOffset;
    if (!events.length) { cursor.offset = nextOffset; await saveCursor(cursor); continue; }
    await send(events, nextOffset, cursor);
  }
}

console.log('Trapman SIEM forwarder active; format=' + format);
for (;;) {
  try { await once(); }
  catch (error) { console.error('forward failed:', error.message); }
  await new Promise((resolve) => setTimeout(resolve, interval));
}
