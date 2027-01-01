import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EventSpool} from '../src/events/spool.js';
test('event spool writes bounded JSONL records',async()=>{const dir=await mkdtemp(join(tmpdir(),'trap-spool-'));try{const s=new EventSpool({dir,maxBytes:100,maxQueue:2});await s.load();assert.equal(s.push({id:'1'}),true);await s.writing;const text=await readFile(join(dir,'events.jsonl'),'utf8');assert.equal(JSON.parse(text).id,'1');assert.equal(s.push({payload:'x'.repeat(200)}),false);assert.equal(s.stats().dropped,1);}finally{await rm(dir,{recursive:true,force:true});}});
