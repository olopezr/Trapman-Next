import { readFile, writeFile } from 'node:fs/promises';
import { buildAttackLayer } from '../src/intel/attack-layer.js';

const [source, destination] = process.argv.slice(2);
if (!source) {
  console.error('usage: npm run attack-layer -- <events.jsonl> [layer.json]');
  process.exit(2);
}
const events = [];
let rejected = 0;
for (const line of (await readFile(source, 'utf8')).split('\n')) {
  if (!line.trim()) continue;
  try { events.push(JSON.parse(line)); } catch { rejected++; }
}
const layer = buildAttackLayer(events);
const output = JSON.stringify(layer, null, 2) + '\n';
if (destination) await writeFile(destination, output, { mode: 0o600 });
else process.stdout.write(output);
console.error(`Layer with ${layer.techniques.length} techniques from ${events.length} events (${rejected} unreadable lines).`);
