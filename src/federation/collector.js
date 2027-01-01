import http from 'node:http';
import { verifyBatch } from './sign.js';
export function createCollector({secret,onBatch=()=>{},maxBytes=1024*1024,now=()=>Date.now()}={}) {
  if(!secret) throw new Error('collector secret is required');
  const seen=new Map();
  return http.createServer((req,res)=>{
    if(req.method!=='POST'||req.url!=='/v1/batches'){res.writeHead(404).end();return;}
    let size=0,parts=[],rejected=false;
    req.on('data',chunk=>{size+=chunk.length;if(size>maxBytes){rejected=true;parts=[];res.writeHead(413).end();req.destroy();}else parts.push(chunk);});
    req.on('end',()=>{
      if(rejected||res.writableEnded)return;
      const body=Buffer.concat(parts).toString('utf8'),signature=String(req.headers['x-trap-signature']||'');
      if(!verifyBatch({body,signature},secret)){res.writeHead(401).end();return;}
      let batch;try{batch=JSON.parse(body);}catch{res.writeHead(400).end();return;}
      const issued=Date.parse(batch.issued_at),age=now()-issued;
      if(batch.schema!=='trapman.batch/v1'||!Array.isArray(batch.events)||batch.events.length>1000||typeof batch.batch_id!=='string'||!Number.isFinite(issued)||age>300000||age< -60000){res.writeHead(400).end();return;}
      for(const [id,ts] of seen)if(now()-ts>300000)seen.delete(id);
      if(seen.has(batch.batch_id)){res.writeHead(409).end();return;}
      seen.set(batch.batch_id,now());if(seen.size>10000)seen.delete(seen.keys().next().value);
      Promise.resolve(onBatch(batch.events)).then(()=>res.writeHead(202).end(),()=>{seen.delete(batch.batch_id);res.writeHead(500).end();});
    });
  });
}
