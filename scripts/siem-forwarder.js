import { appendFile, chmod, mkdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import { buildPayload, endpointHeaders, SIEM_FORMATS } from '../src/siem/transport.js';
import { severity } from '../src/siem/format.js';
import { appendBoundedJsonl } from '../src/siem/wazuh-file.js';
import { openJsonlSnapshot } from '../src/events/jsonl-reader.js';
import { parseEvent, resumeOffset } from '../src/events/cursor.js';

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
// Tools that open an alert for each event get the notable ones only.
const minSeverity = Number(process.env.TRAP_SIEM_MIN_SEVERITY || (['thehive-alert', 'misp-event'].includes(format) ? 5 : 0));
// An event that the receiver will never take must not hold up all the others. A run of them
// says that the settings are wrong, not the events: then they wait.
const NEVER = new Set([400, 413, 422]);
const MAX_REFUSED = 20;
const rejected = `${state}.rejected.jsonl`;
let refusedInRow = 0;
class Refused extends Error {}

if (!SIEM_FORMATS.includes(format)) { console.error('TRAP_SIEM_FORMAT must be one of ' + SIEM_FORMATS.join(', ')); process.exit(2); }
if (format !== 'wazuh-jsonl' && !endpoint) { console.error('TRAP_SIEM_URL is required'); process.exit(2); }
if (!Number.isFinite(interval) || interval < 250 || interval > 300_000) { console.error('TRAP_SIEM_INTERVAL_MS must be between 250 and 300000'); process.exit(2); }
if (!Number.isInteger(minSeverity) || minSeverity < 0 || minSeverity > 10) { console.error('TRAP_SIEM_MIN_SEVERITY must be an integer from 0 to 10'); process.exit(2); }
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

async function post(events) {
  const payload = buildPayload(format, events, {
    index,
    source: process.env.TRAP_SPLUNK_SOURCE || 'trapman-next',
    sourcetype: process.env.TRAP_SPLUNK_SOURCETYPE || 'trapman:json'
  });
  if (format === 'wazuh-jsonl') {
    const cap = Number(process.env.TRAP_WAZUH_MAX_MB || 64) * 1024 * 1024;
    await appendBoundedJsonl(wazuhFile, payload, { maxBytes: cap });
  } else {
    const response = await fetch(url, {
      method: 'POST',
      headers: endpointHeaders(format, format === 'sentinel-dcr' ? await sentinelToken() : token),
      body: payload,
      signal: AbortSignal.timeout(15_000)
    });
    const responseText = await response.text();
    if (!response.ok) {
      // TheHive has it already: the same event was sent before.
      if (format === 'thehive-alert' && response.status === 400 && /already exist/i.test(responseText)) return;
      const Kind = NEVER.has(response.status) ? Refused : Error;
      throw new Kind('SIEM collector returned HTTP ' + response.status + ': ' + responseText.slice(0, 300));
    }
    if (format === 'elastic-bulk' && responseText) {
      const result = JSON.parse(responseText);
      if (result.errors === true) {
        const failed = (result.items || []).map((item) => item?.index?.status).filter((status) => !(status < 300));
        const Kind = failed.length && failed.every((status) => NEVER.has(status)) ? Refused : Error;
        throw new Kind('Elasticsearch/OpenSearch bulk ingestion reported errors');
      }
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
}

async function setAside(event, reason) {
  const size = (await stat(rejected).catch(() => null))?.size ?? 0;
  if (size > 1024 * 1024) await rename(rejected, `${rejected}.1`);
  await appendFile(rejected, JSON.stringify({ at: new Date().toISOString(), id: event.id, reason }) + '\n', { mode: 0o600 });
  console.error('refused by the SIEM and set aside:', event.id, reason);
}

async function deliver(events) {
  try {
    await post(events);
    refusedInRow = 0;
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    // One at a time, to find which of a batch it is.
    if (events.length > 1) { for (const event of events) await deliver([event]); return; }
    if (refusedInRow >= MAX_REFUSED) throw new Error(`${refusedInRow} events in a row were refused, check the SIEM settings: ${error.message}`);
    refusedInRow++;
    await setAside(events[0], error.message);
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

    const batchMode = ['elastic-bulk', 'splunk-hec', 'sentinel-dcr'].includes(format);
    let events = [];
    let nextOffset = cursor.offset, lastId = cursor.lastId;
    // The cursor marks the last event dealt with, whether it was sent or below the severity asked for.
    const mark = async () => {
      cursor.offset = nextOffset;
      cursor.lastId = lastId;
      await saveCursor(cursor);
    };
    const flush = async () => {
      if (!events.length) return;
      await deliver(events);
      events = [];
      await mark();
    };
    for await (const record of snapshot.lines(cursor.offset)) {
      nextOffset = record.offset;
      if (!record.line) continue;
      const event = parseEvent(record.line);
      if (!event) { console.error('skipped an unreadable event line'); continue; }
      lastId = event.id ?? lastId;
      if (severity(event) < minSeverity) continue;
      events.push(event);
      if (!batchMode || events.length >= batchSize) await flush();
    }
    await flush();
    if (nextOffset > cursor.offset) await mark();
  } finally {
    await snapshot.close();
  }
}

console.log('Trapman SIEM forwarder active; format=' + format + '; minimum severity=' + minSeverity);
for (;;) {
  try { await once(); }
  catch (error) { console.error('forward failed:', error.message); }
  await new Promise((resolve) => setTimeout(resolve, interval));
}
