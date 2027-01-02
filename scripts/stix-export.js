import { readFile, writeFile } from 'node:fs/promises';
import { buildStixBundle } from '../src/intel/stix.js';
import { parseEvent } from '../src/events/cursor.js';

const source = process.argv[2];
const destination = process.argv[3];
if (!source) {
  console.error('usage: npm run stix-export -- <events.jsonl> [output.json]');
  process.exit(2);
}
const text = await readFile(source, 'utf8');
const events = text.split('\n').map(parseEvent).filter(Boolean);
const bundle = buildStixBundle(events);
const output = JSON.stringify(bundle, null, 2) + '\n';
if (destination) await writeFile(destination, output, { mode: 0o600 });
else process.stdout.write(output);
console.error('Exported ' + (bundle.objects.length - 1) + ' public-IP indicators from ' + events.length + ' events.');
