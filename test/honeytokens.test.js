import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Honeytokens} from '../src/honeytokens.js';
test('honeytokens are scoped and tamper evident',()=>{
 const h=new Honeytokens('unit-test-secret');const token=h.issue('gitlab');
 assert.deepEqual(h.inspect(token),{valid:true,scope:'gitlab'});
 assert.equal(h.inspect(token+'x').valid,false);assert.equal(h.inspect('ordinary-password').valid,false);
});
