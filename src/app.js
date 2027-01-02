import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { makeSeed } from './seed.js';
import { makeWorld } from './world.js';
import { makeServices } from './services.js';
import { Telemetry } from './telemetry.js';
import { Origins } from './origin.js';
import { Capture } from './capture.js';
import { Adapt } from './adapt.js';
import { Firewall } from './firewall.js';
import { clientKey, createTrap } from './trap.js';
import { DecoyIngest } from './decoys/ingest.js';
import { Access } from './access.js';
import { createDashboard } from './dashboard.js';
import { EventSpool } from './events/spool.js';
import { Honeytokens } from './honeytokens.js';
import { IncidentStore } from './incidents/store.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const listen = (server, port, host) => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(port, host, () => { server.off('error', reject); resolve(server.address().port); });
});

export async function startApp(cfg, secret, { persist = true } = {}) {
  const origins = new Origins();
  // Optional: without a readable file the maze runs, only without network names.
  await origins.load(cfg.asnFile).catch((e) => console.error(`Address data not loaded: ${e.message}`));
  const world = makeWorld(makeSeed(secret), cfg);
  const adapt = new Adapt({ world, on: cfg.adapt, times: cfg.adaptTimes });
  const telemetry = new Telemetry({ dir: persist ? cfg.dataDir : null, maxLogBytes: cfg.maxLogBytes, origins, restore: (ev) => adapt.restore(ev) });
  await telemetry.load();
  adapt.write = (line) => telemetry.append(`${JSON.stringify(line)}\n`);
  const capture = new Capture({ dir: persist && cfg.capture ? join(cfg.dataDir, 'capture') : null, maxBytes: cfg.maxCaptureBytes });
  const eventSpool = persist ? new EventSpool({ dir: join(cfg.dataDir, 'events-v1'), maxBytes: cfg.eventMaxBytes, retentionDays: cfg.eventRetentionDays }) : null;
  await eventSpool?.load();
  eventSpool?.start();
  await capture.load({ version: VERSION, node: process.version, domain: cfg.domain, epoch: cfg.epoch });
  const trap = createTrap({ cfg, world, handle: makeServices(world, adapt, { mcp: cfg.mcp }), telemetry, capture, eventSpool, honeytokens: new Honeytokens(secret), adapt, firewall: new Firewall({ world, on: cfg.firewall }) });
  const access = new Access(persist ? cfg.dataDir : null);
  // A register that cannot be read is left untouched and switched off: it must not take the maze down.
  const incidentStore = persist ? await new IncidentStore({ dir: join(cfg.dataDir, 'incidents') }).load()
    .catch((e) => { console.error(`Incident register not loaded: ${e.message}`); return null; }) : null;
  const dash = createDashboard({ access, telemetry, capture, eventSpool, incidentStore, adapt, firewall: cfg.firewall, domain: cfg.domain, company: cfg.company, correlatedFile: cfg.correlatedEvents });
  const port = await listen(trap, cfg.port, cfg.host);
  const dashPort = await listen(dash, cfg.dashPort, cfg.dashHost);
  // The protocol decoys run apart; what they saw joins the same event spool.
  const decoys = eventSpool && cfg.decoyLog ? await new DecoyIngest({
    file: cfg.decoyLog, allowed: cfg.allow, push: (event) => eventSpool.push(event), sessionOf: (ip) => world.hex(8, 'sid', clientKey(ip))
  }).start() : null;
  const close = async () => {
    for (const s of [trap, dash]) { s.close(); s.closeAllConnections(); }
    // Let requests that are still reading or waiting finish their log line first.
    await trap.drain();
    trap.flush();
    while (telemetry.writing) await telemetry.writing;
    await capture.writing;
    await decoys?.stop();
    await eventSpool?.close();
  };
  return { access, telemetry, world, port, dashPort, decoys, close, flush: trap.flush };
}
