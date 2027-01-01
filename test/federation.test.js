import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createCollector} from '../src/federation/collector.js';
import {signBatch} from '../src/federation/sign.js';
test('collector accepts signed batches and rejects tampering and replay',async()=>{
 const received=[];const server=createCollector({secret:'shared-test-key',onBatch:events=>received.push(...events)});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 try{
  const url='http://127.0.0.1:'+server.address().port+'/v1/batches';
  const batch=signBatch([{id:'evt-1'}],'shared-test-key');
  const headers={'content-type':'application/json','x-trap-signature':batch.signature};
  const ok=await fetch(url,{method:'POST',headers,body:batch.body});
  assert.equal(ok.status,202);assert.equal(received.length,1);
  const replay=await fetch(url,{method:'POST',headers,body:batch.body});
  assert.equal(replay.status,409);
  const bad=await fetch(url,{method:'POST',headers,body:batch.body+' '});
  assert.equal(bad.status,401);
 }finally{await new Promise(resolve=>server.close(resolve));}
});
