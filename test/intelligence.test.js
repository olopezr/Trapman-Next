import {test} from 'node:test';
import assert from 'node:assert/strict';
import {classifyVisitor} from '../src/intel/classifier.js';
import {mapTechniques} from '../src/intel/attack-map.js';
test('classifier reports evidence and bounded confidence without attribution',()=>{
 const r=classifyVisitor([{ts:1,ua:'curl/8.0',path:'/'}]);
 assert.equal(r.kind,'automation-or-script');assert.ok(r.confidence<=1);assert.ok(r.confidence>=0);
});
test('ATT&CK mapping identifies common discovery and exposure probes',()=>{
 const ids=mapTechniques({method:'GET',path:'/actuator/env/.git',ua:'curl/8.0'}).map(x=>x.id);
 assert.ok(ids.includes('T1190'));assert.ok(ids.includes('T1595'));
});
