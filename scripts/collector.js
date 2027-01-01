import { mkdir, appendFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createCollector } from '../src/federation/collector.js';
import { ReplayStore } from '../src/federation/replay-store.js';
import { SensorCorrelator } from '../src/intel/correlation.js';

const secret = process.env.TRAP_FEDERATION_SECRET;
const host = process.env.TRAP_COLLECTOR_HOST || '127.0.0.1';
const port = Number(process.env.TRAP_COLLECTOR_PORT || 9192);
const dir = process.env.TRAP_COLLECTOR_DIR || 'data/federation';
if (!secret) { console.error('TRAP_FEDERATION_SECRET is required'); process.exit(2); }
await mkdir(dir, { recursive: true, mode: 0o700 });

const replayStore = await ReplayStore.open({
  file: process.env.TRAP_COLLECTOR_REPLAY_FILE || join(dir, 'replay.json'),
  ttlMs: 300_000,
  maxEntries: 10_000
});
const correlator = await SensorCorrelator.open({
  secret,
  file: process.env.TRAP_COLLECTOR_CORRELATION_FILE || join(dir, 'correlation.json')
});

const server = createCollector({
  secret,
  replayStore,
  onBatch: async (events) => {
    const enriched = events.map((event) => {
      const correlation = correlator.observe(event);
      return correlation ? { ...event, correlation } : event;
    });
    await appendFile(join(dir, 'events.jsonl'), enriched.map((event) => JSON.stringify(event)).join('\n') + '\n', { mode: 0o600 });
    await correlator.save();
  }
});
server.listen(port, host, () => console.log('Trapman federation collector listening on ' + host + ':' + port));
