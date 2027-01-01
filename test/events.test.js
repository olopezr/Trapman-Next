import {test} from 'node:test';
import assert from 'node:assert/strict';
import {eventEnvelope} from '../src/events/envelope.js';
import {signBatch,verifyBatch} from '../src/federation/sign.js';
test('event envelope is versioned and excludes raw payload',()=>{
 const e=eventEnvelope({sid:'s1',ip:'192.0.2.1',ua:'test',method:'get',host:'www',path:'/',status:200,body:'secret'},1000);
 assert.equal(e.schema,'trapman.event/v1');assert.equal(e.request.method,'GET');assert.equal(e.privacy.raw_payload_included,false);
 assert.equal(Object.hasOwn(e,'body'),false);
});
test('federation batch signature detects tampering',()=>{
 const b=signBatch([{id:'e1'}],'test-federation-key-0123456789abcdef');assert.equal(verifyBatch(b,'test-federation-key-0123456789abcdef'),true);
 assert.equal(verifyBatch({...b,body:b.body+'x'},'test-federation-key-0123456789abcdef'),false);
});
