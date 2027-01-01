import http from 'node:http';
import { verifyBatch } from './sign.js';
export function createCollector({secret,onBatch=()=>{},maxBytes=1024*1024}={}) {
  if(!secret) throw new Error('collector secret is required');
  return http.createServer((req,res)=>{
    if(req.method!=='POST'||req.url!=='/v1/batches'){res.writeHead(404).end();return;}
    let size=0,parts=[],rejected=false;
    req.on('data',chunk=>{size+=chunk.length;if(size>maxBytes){rejected=true;parts=[];res.writeHead(413).end();req.destroy();}else parts.push(chunk);});
    req.on('end',()=>{
      if(rejected||res.writableEnded)return;
      const body=Buffer.concat(parts).toString('utf8'),signature=String(req.headers['x-trap-signature']||'');
      if(!verifyBatch({body,signature},secret)){res.writeHead(401).end();return;}
      let batch;try{batch=JSON.parse(body);}catch{res.writeHead(400).end();return;}
      if(batch.schema!=='trapman.batch/v1'||!Array.isArray(batch.events)||batch.events.length>1000){res.writeHead(400).end();return;}
      Promise.resolve(onBatch(batch.events)).then(()=>res.writeHead(202).end(),()=>res.writeHead(500).end());
    });
  });
}
