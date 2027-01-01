import { readFile, writeFile } from 'node:fs/promises';
import { buildInvestigationTimeline } from '../src/intel/timeline.js';

const source = process.argv[2];
const destination = process.argv[3];
if (!source) {
  console.error('usage: npm run timeline -- <events.jsonl> [output.json]');
  process.exit(2);
}
const raw = await readFile(source, 'utf8');
const events = [];
let rejectedLines = 0;
for (const line of raw.split('\n')) {
  if (!line.trim()) continue;
  try { events.push(JSON.parse(line)); } catch { rejectedLines++; }
}
const timeline = buildInvestigationTimeline(events);
timeline.summary.malformed_json_lines = rejectedLines;
const output = JSON.stringify(timeline, null, 2) + '\n';
if (destination) await writeFile(destination, output, { mode: 0o600 });
else process.stdout.write(output);
console.error('Built ' + timeline.sessions.length + ' session timelines from ' + timeline.summary.accepted_events + ' events.');
