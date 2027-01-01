import {test} from 'node:test';
import assert from 'node:assert/strict';
import {classifyVisitor} from '../src/intel/classifier.js';
import {mapTechniques} from '../src/intel/attack-map.js';

test('classifier reports evidence and bounded confidence without attribution',()=>{
 const r=classifyVisitor([{ts:1,ua:'curl/8.0',path:'/'}]);
 assert.equal(r.kind,'automation-or-script');assert.ok(r.confidence<=1);assert.ok(r.confidence>=0);
 assert.equal(r.observations.matchedScriptedClient,true);
});
test('AI crawler matching uses explicit crawler identifiers across the session',()=>{
 const r=classifyVisitor([
  {ts:1,ua:'Mozilla/5.0',path:'/'},
  {ts:2,ua:'Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)',path:'/robots.txt'}
 ]);
 assert.equal(r.kind,'declared-ai-crawler');
 assert.equal(r.observations.matchedAiCrawler,true);
 assert.match(r.reasons[0],/known AI crawler identifier/);
});
test('generic vendor names and generic agent wording do not imply an AI crawler',()=>{
 for (const ua of ['OpenAI SDK/1.0','Anthropic client','my-agent/2.0','Artificial Intelligence research tool']) {
  const r=classifyVisitor([{ts:1,ua,path:'/'}]);
  assert.notEqual(r.kind,'declared-ai-crawler',ua);
  assert.equal(r.observations.matchedAiCrawler,false,ua);
 }
});
test('a later browser-like user-agent does not erase earlier scripted-client evidence',()=>{
 const r=classifyVisitor([
  {ts:1,ua:'curl/8.0',path:'/a'},
  {ts:2,ua:'Mozilla/5.0',path:'/b'}
 ]);
 assert.equal(r.kind,'automation-or-script');
 assert.equal(r.observations.matchedScriptedClient,true);
});
test('ATT&CK mapping identifies common discovery and exposure probes',()=>{
 const ids=mapTechniques({method:'GET',path:'/actuator/env/.git',ua:'curl/8.0'}).map(x=>x.id);
 assert.ok(ids.includes('T1190'));assert.ok(ids.includes('T1595'));
});
test('validated synthetic honeytoken reuse maps to Valid Accounts',()=>{
 const techniques=mapTechniques({method:'POST',path:'/login',honeytoken_scope:'gitlab'});
 const technique=techniques.find((item)=>item.id==='T1078');
 assert.ok(technique);assert.equal(technique.name,'Valid Accounts');assert.equal(technique.confidence,0.92);
}); 

test('classifier cadence is invariant to out-of-order event ingestion',()=>{
 const ordered=classifyVisitor([
  {ts:1000,ua:'Mozilla/5.0',path:'/a'},
  {ts:1100,ua:'Mozilla/5.0',path:'/b'},
  {ts:1200,ua:'Mozilla/5.0',path:'/c'},
  {ts:1300,ua:'Mozilla/5.0',path:'/d'}
 ]);
 const shuffled=classifyVisitor([
  {ts:1300,ua:'Mozilla/5.0',path:'/d'},
  {ts:1000,ua:'Mozilla/5.0',path:'/a'},
  {ts:1200,ua:'Mozilla/5.0',path:'/c'},
  {ts:1100,ua:'Mozilla/5.0',path:'/b'}
 ]);
 assert.equal(shuffled.kind,ordered.kind);
 assert.equal(shuffled.observations.rapidRequestRatio,ordered.observations.rapidRequestRatio);
 assert.equal(shuffled.observations.rapidRequestRatio,1);
});

test('classifier ignores malformed session rows and counts only valid events',()=>{
 const r=classifyVisitor([
  null,
  'not-an-event',
  [],
  {ts:1000,ua:'curl/8.0',path:'/safe'},
  {ts:'not-a-timestamp',ua:'Mozilla/5.0',path:'/other'}
 ]);
 assert.equal(r.kind,'automation-or-script');
 assert.equal(r.observations.requests,2);
 assert.equal(r.observations.userAgentSamples,2);
 assert.equal(r.observations.matchedScriptedClient,true);
});

test('invalid timestamps do not create synthetic rapid-cadence evidence',()=>{
 const r=classifyVisitor([
  {ts:'invalid',ua:'Mozilla/5.0',path:'/a'},
  {ts:null,ua:'Mozilla/5.0',path:'/b'},
  {ts:undefined,ua:'Mozilla/5.0',path:'/c'}
 ]);
 assert.equal(r.observations.rapidRequestRatio,0);
 assert.equal(r.kind,'unknown');
});
