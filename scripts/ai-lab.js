import { readFile } from 'node:fs/promises';
import { classifyVisitor } from '../src/intel/classifier.js';
const file=process.argv[2];if(!file){console.error('usage: node scripts/ai-lab.js labelled-events.jsonl');process.exit(2);}
const rows=(await readFile(file,'utf8')).split('\n').filter(Boolean).map(x=>JSON.parse(x));
const sessions=new Map();for(const e of rows){const key=e.sid||'unknown';if(!sessions.has(key))sessions.set(key,[]);sessions.get(key).push(e);}
const report=[...sessions].map(([sid,events])=>({sid,expected:events.find(e=>e.expected)?.expected||null,result:classifyVisitor(events)}));
const labelled=report.filter(x=>x.expected),correct=labelled.filter(x=>x.expected===x.result.kind).length;
const metrics={sessions:report.length,labelled:labelled.length,accuracy:labelled.length?correct/labelled.length:null};
process.stdout.write(JSON.stringify({schema:'trapman.ai-lab/v1',metrics,report},null,2)+'\n');
