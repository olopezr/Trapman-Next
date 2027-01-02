import { chmod, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { createCollector } from '../src/federation/collector.js';
import { ReplayStore } from '../src/federation/replay-store.js';
import { SensorCorrelator } from '../src/intel/correlation.js';
import { EventSpool } from '../src/events/spool.js';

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
await chmod(dir, 0o700);

const replayStore = await ReplayStore.open({
  file: process.env.TRAP_COLLECTOR_REPLAY_FILE || join(dir, 'replay.json'),
  ttlMs: 420_000,
  maxEntries: 10_000
});
const eventMaxMb = Number(process.env.TRAP_COLLECTOR_EVENT_MAX_MB || 256);
const eventRetentionDays = Number(process.env.TRAP_COLLECTOR_EVENT_RETENTION_DAYS || 30);
if (!Number.isInteger(eventMaxMb) || eventMaxMb < 1 || eventMaxMb > 4096) throw new Error('TRAP_COLLECTOR_EVENT_MAX_MB must be an integer from 1 to 4096');
if (!Number.isInteger(eventRetentionDays) || eventRetentionDays < 1 || eventRetentionDays > 3650) throw new Error('TRAP_COLLECTOR_EVENT_RETENTION_DAYS must be an integer from 1 to 3650');
const eventSpool = await new EventSpool({
  dir: process.env.TRAP_COLLECTOR_EVENTS_DIR || join(dir, 'events'),
  maxBytes: eventMaxMb * 1024 * 1024,
  retentionDays: eventRetentionDays
}).load();
eventSpool.start();
const correlator = await SensorCorrelator.open({
  secret: correlationSecret,
  file: process.env.TRAP_COLLECTOR_CORRELATION_FILE || join(dir, 'correlation.json')
});

const server = createCollector({
  secret,
  keys,
  replayStore,
  onBatch: async (events, batch) => {
    // The correlation is the collector's own finding: one that a sensor claims is dropped.
    const enriched = events.map(({ correlation: _claimed, ...event }) => {
      const correlation = correlator.observe(event);
      return correlation ? { ...event, correlation, federation_sensor_id: batch.sensor_id } : { ...event, federation_sensor_id: batch.sensor_id };
    });
    const droppedBefore = eventSpool.stats().dropped;
    for (const event of enriched) if (!eventSpool.push(event)) throw new Error('federation event spool queue is full');
    if (eventSpool.writing) await eventSpool.writing;
    if (eventSpool.stats().dropped > droppedBefore) throw new Error('federation event spool dropped one or more events');
    await correlator.save();
  }
});
server.listen(port, host, () => console.log('Trapman federation collector listening on ' + host + ':' + port));
const shutdown = () => server.close(async () => { await eventSpool.close(); process.exit(0); });
process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
