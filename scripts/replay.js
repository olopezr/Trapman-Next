import { readFile } from 'node:fs/promises';
import { classifyVisitor } from '../src/intel/classifier.js';
const file=process.argv[2];if(!file){console.error('usage: node scripts/replay.js events.json');process.exit(2);}
const raw=JSON.parse(await readFile(file,'utf8'));const sessions=new Map();
for(const e of raw){const k=e.sid||'unknown';if(!sessions.has(k))sessions.set(k,[]);sessions.get(k).push(e);}
const report=[...sessions].map(([session,events])=>({session,classification:classifyVisitor(events)}));
process.stdout.write(JSON.stringify({schema:'trapman.replay/v1',sessions:report.length,report},null,2)+'\n');
