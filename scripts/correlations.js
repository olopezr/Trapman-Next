import { readFile, writeFile } from 'node:fs/promises';
import { parseEvent } from '../src/events/cursor.js';
import { buildCrossSensorView } from '../src/intel/correlation-view.js';

// For the event file of a federation collector: which addresses were seen by several sensors.
const [source, destination] = process.argv.slice(2);
if (!source) {
  console.error('usage: npm run correlations -- <events.jsonl> [output.json]');
  process.exit(2);
}
const events = (await readFile(source, 'utf8')).split('\n').map(parseEvent).filter(Boolean);
const view = buildCrossSensorView(events, { maxEvents: 100_000 });
view.investigations.sort((a, b) => b.sensor_count - a.sensor_count || b.event_count - a.event_count);
const output = JSON.stringify(view, null, 2) + '\n';
if (destination) await writeFile(destination, output, { mode: 0o600 });
else process.stdout.write(output);
console.error(`${view.summary.groups} groups from ${view.summary.correlated_events} correlated events.`);
