import { randomUUID } from 'node:crypto';
import { rename, rm, writeFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { openJsonlSnapshot } from '../src/events/jsonl-reader.js';
import { parseEvent } from '../src/events/cursor.js';
import { allowList, buildBlocklist } from '../src/intel/blocklist.js';
import { evidenceOf } from '../src/intel/stix.js';

// Writes the list. Applying it is left to the firewall of whoever runs this: nothing here does.
const env = process.env;
const source = process.argv[2] || env.TRAP_BLOCKLIST_SOURCE;
const destination = process.argv[3] || env.TRAP_BLOCKLIST_OUTPUT;
const interval = Number(env.TRAP_BLOCKLIST_INTERVAL_MS || 0);
if (!source) {
  console.error('usage: npm run blocklist -- <events.jsonl> [blocklist.txt]');
  process.exit(2);
}
if (interval && (!destination || !(interval >= 1000 && interval <= 86_400_000))) {
  console.error('TRAP_BLOCKLIST_INTERVAL_MS needs an output file and must be from 1000 to 86400000');
  process.exit(2);
}
const options = {
  days: Number(env.TRAP_BLOCKLIST_DAYS || 7),
  minAttacks: Number(env.TRAP_BLOCKLIST_MIN_ATTACKS || 3),
  allow: allowList(env.TRAP_BLOCKLIST_ALLOW)
};

// A firewall may read at any moment: it sees the old file or the new one, never half of one.
async function replace(file, content) {
  const temp = file + '.' + randomUUID() + '.tmp';
  try {
    await writeFile(temp, content, { mode: 0o640 });
    await rename(temp, file);
  } catch (error) {
    await rm(temp, { force: true }).catch(() => {});
    throw error;
  }
}

async function once() {
  const events = [];
  const snapshot = await openJsonlSnapshot(source);
  try {
    for await (const { line } of snapshot.lines()) {
      const event = parseEvent(line), seen = event && evidenceOf(event);
      if (seen && (seen.honeytoken || seen.attack)) events.push(event);
    }
  } finally { await snapshot.close(); }
  const entries = buildBlocklist(events, options);
  const list = entries.map((entry) => entry.ip + '\n').join('');
  if (!destination) process.stdout.write(list);
  else {
    await replace(destination + '.reasons.json', JSON.stringify(entries, null, 2) + '\n');
    await replace(destination, list);
  }
  return entries.length;
}

let last = null;
for (;;) {
  try {
    const count = await once();
    if (count !== last) console.error(`${count} addresses on the blocklist.`);
    last = count;
  } catch (error) {
    if (!interval) throw error;
    if (error.code !== 'ENOENT') console.error('blocklist failed:', error.message);
  }
  if (!interval) break;
  await sleep(interval);
}
