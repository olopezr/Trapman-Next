import { appendFile, chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import { buildPayload, endpointHeaders, SIEM_FORMATS } from '../src/siem/transport.js';

const source = process.env.TRAP_SIEM_SOURCE || '/data/events-v1/events.jsonl';
const state = process.env.TRAP_SIEM_STATE || '/state/cursor';
const endpoint = process.env.TRAP_SIEM_URL;
const token = process.env.TRAP_SIEM_TOKEN || '';
const azureTenant = process.env.TRAP_AZURE_TENANT_ID || '';
const azureClient = process.env.TRAP_AZURE_CLIENT_ID || '';
const azureSecret = process.env.TRAP_AZURE_CLIENT_SECRET || '';
const hasAzureCredentials = !!(azureTenant && azureClient && azureSecret);
const hasPartialAzureCredentials = !!(azureTenant || azureClient || azureSecret) && !hasAzureCredentials;
const format = process.env.TRAP_SIEM_FORMAT || 'ecs';
const wazuhFile = process.env.TRAP_WAZUH_FILE || '/output/trapman.json';
const interval = Number(process.env.TRAP_SIEM_INTERVAL_MS || 5000);
const batchSize = Math.max(1, Math.min(500, Number(process.env.TRAP_SIEM_BATCH_SIZE || 100)));
const index = process.env.TRAP_ELASTIC_INDEX || 'trapman-events';

if (!SIEM_FORMATS.includes(format)) { console.error('TRAP_SIEM_FORMAT must be one of ' + SIEM_FORMATS.join(', ')); process.exit(2); }
if (format !== 'wazuh-jsonl' && !endpoint) { console.error('TRAP_SIEM_URL is required'); process.exit(2); }
if (!Number.isFinite(interval) || interval < 250 || interval > 300_000) { console.error('TRAP_SIEM_INTERVAL_MS must be between 250 and 300000'); process.exit(2); }
if (hasPartialAzureCredentials) { console.error('All TRAP_AZURE_TENANT_ID, TRAP_AZURE_CLIENT_ID and TRAP_AZURE_CLIENT_SECRET values are required together'); process.exit(2); }
if (format === 'sentinel-dcr' && !token && !hasAzureCredentials) { console.error('Sentinel DCR needs TRAP_SIEM_TOKEN or Azure client credentials'); process.exit(2); }
if (['splunk-hec', 'elastic-bulk', 'thehive-alert', 'misp-event'].includes(format) && !token) {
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

let cachedAzureToken = null, cachedAzureExpiry = 0;
async function sentinelToken() {
  if (token) return token;
  if (cachedAzureToken && Date.now() < cachedAzureExpiry - 60_000) return cachedAzureToken;
  const form = new URLSearchParams({ grant_type: 'client_credentials', client_id: azureClient, client_secret: azureSecret, scope: 'https://monitor.azure.com/.default' });
  const response = await fetch('https://login.microsoftonline.com/' + encodeURIComponent(azureTenant) + '/oauth2/v2.0/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form, signal: AbortSignal.timeout(15_000)
  });
  const body = await response.text();
  if (!response.ok) throw new Error('Azure token endpoint returned HTTP ' + response.status + ': ' + body.slice(0, 300));
  const result = JSON.parse(body);
  if (!result.access_token || !Number.isFinite(Number(result.expires_in))) throw new Error('Azure token response is missing access_token or expires_in');
  cachedAzureToken = result.access_token;
  cachedAzureExpiry = Date.now() + Number(result.expires_in) * 1000;
  return cachedAzureToken;
}

async function send(events, nextOffset, cursor) {
  const payload = buildPayload(format, events, {
    index,
    source: process.env.TRAP_SPLUNK_SOURCE || 'trapman-next',
    sourcetype: process.env.TRAP_SPLUNK_SOURCETYPE || 'trapman:json'
  });
  if (format === 'wazuh-jsonl') {
    await mkdir(dirname(wazuhFile), { recursive: true, mode: 0o750 });
    const current = await readFile(wazuhFile).catch((error) => error.code === 'ENOENT' ? Buffer.alloc(0) : Promise.reject(error));
    const cap = Number(process.env.TRAP_WAZUH_MAX_MB || 64) * 1024 * 1024;
    if (!Number.isSafeInteger(cap) || cap < 1024 * 1024 || cap > 4096 * 1024 * 1024) throw new Error('TRAP_WAZUH_MAX_MB must be between 1 and 4096');
    const incoming = Buffer.from(payload);
    const combined = Buffer.concat([current, incoming]);
    const bounded = combined.length > cap ? combined.subarray(combined.length - cap) : combined;
    const firstNewline = bounded.indexOf(10);
    const safe = firstNewline >= 0 && bounded.length > cap - Math.max(cap - incoming.length, 0) ? bounded.subarray(firstNewline + 1) : bounded;
    const temp = wazuhFile + '.' + randomUUID() + '.tmp';
    try { await writeFile(temp, safe, { mode: 0o640 }); await chmod(temp, 0o640); await rename(temp, wazuhFile); }
    catch (error) { await rm(temp, { force: true }).catch(() => {}); throw error; }
  } else {
    const response = await fetch(url, {
      method: 'POST',
      headers: endpointHeaders(format, format === 'sentinel-dcr' ? await sentinelToken() : token),
      body: payload,
      signal: AbortSignal.timeout(15_000)
    });
    const responseText = await response.text();
    if (!response.ok) throw new Error('SIEM collector returned HTTP ' + response.status + ': ' + responseText.slice(0, 300));
    if (format === 'elastic-bulk' && responseText) {
      const result = JSON.parse(responseText);
      if (result.errors === true) throw new Error('Elasticsearch/OpenSearch bulk ingestion reported errors');
    }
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
