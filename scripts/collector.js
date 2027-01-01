import { mkdir, appendFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createCollector } from '../src/federation/collector.js';
import { ReplayStore } from '../src/federation/replay-store.js';
import { SensorCorrelator } from '../src/intel/correlation.js';

const secret = process.env.TRAP_FEDERATION_SECRET || null;
let keys = null;
try { if (process.env.TRAP_FEDERATION_KEYS_JSON) keys = JSON.parse(process.env.TRAP_FEDERATION_KEYS_JSON); }
catch { console.error('TRAP_FEDERATION_KEYS_JSON must be valid JSON'); process.exit(2); }
const correlationSecret = process.env.TRAP_FEDERATION_CORRELATION_SECRET || secret;
const host = process.env.TRAP_COLLECTOR_HOST || '127.0.0.1';
const port = Number(process.env.TRAP_COLLECTOR_PORT || 9192);
const dir = process.env.TRAP_COLLECTOR_DIR || 'data/federation';
if (!correlationSecret) { console.error('TRAP_FEDERATION_SECRET or TRAP_FEDERATION_CORRELATION_SECRET is required'); process.exit(2); }
await mkdir(dir, { recursive: true, mode: 0o700 });

const replayStore = await ReplayStore.open({
  file: process.env.TRAP_COLLECTOR_REPLAY_FILE || join(dir, 'replay.json'),
  ttlMs: 300_000,
  maxEntries: 10_000
});
const correlator = await SensorCorrelator.open({
  secret: correlationSecret,
  file: process.env.TRAP_COLLECTOR_CORRELATION_FILE || join(dir, 'correlation.json')
});

const server = createCollector({
  secret,
  keys,
  replayStore,
  onBatch: async (events, batch) => {
    const enriched = events.map((event) => {
      const correlation = correlator.observe(event);
      return correlation ? { ...event, correlation, federation_sensor_id: batch.sensor_id } : { ...event, federation_sensor_id: batch.sensor_id };
    });
    await appendFile(join(dir, 'events.jsonl'), enriched.map((event) => JSON.stringify(event)).join('\n') + '\n', { mode: 0o600 });
    await correlator.save();
  }
});
server.listen(port, host, () => console.log('Trapman federation collector listening on ' + host + ':' + port));
