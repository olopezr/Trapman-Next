import { readFile } from 'node:fs/promises';
import { classifyVisitor } from '../src/intel/classifier.js';
import { evaluateLabels } from '../src/intel/evaluation.js';

const file = process.argv[2];
if (!file) {
  console.error('usage: node scripts/ai-lab.js labelled-events.jsonl');
  process.exit(2);
}
const input = await readFile(file, 'utf8');
if (Buffer.byteLength(input) > 64 * 1024 * 1024) throw new Error('input exceeds 64 MiB limit');
const rows = [];
for (const [index, line] of input.split(/\r?\n/).entries()) {
  if (!line.trim()) continue;
  let event;
  try { event = JSON.parse(line); } catch { throw new Error(`invalid JSON on line ${index + 1}`); }
  if (!event || typeof event !== 'object' || Array.isArray(event)) throw new Error(`event on line ${index + 1} must be a JSON object`);
  rows.push(event);
}
const sessions = new Map();
for (const event of rows) {
  const key = typeof event.sid === 'string' && event.sid ? event.sid : 'unknown';
  if (!sessions.has(key)) sessions.set(key, []);
  sessions.get(key).push(event);
}
const report = [...sessions].map(([sid, events]) => {
  const expected = events.find((event) => typeof event.expected === 'string' && event.expected)?.expected ?? null;
  const result = classifyVisitor(events);
  return { sid, expected, result };
});
const metrics = evaluateLabels(report.map((row) => ({ expected: row.expected, predicted: row.result.kind, confidence: row.result.confidence })));
process.stdout.write(JSON.stringify({ schema: 'trapman.ai-lab/v3', metrics, report }, null, 2) + '\n');
