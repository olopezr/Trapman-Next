import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { toEcs,toCef } from '../src/siem/format.js';
const source=process.env.TRAP_SIEM_SOURCE||'data/events-v1/events.jsonl';
const state=process.env.TRAP_SIEM_STATE||'/state/cursor';
const endpoint=process.env.TRAP_SIEM_URL;
const token=process.env.TRAP_SIEM_TOKEN||'';
const format=process.env.TRAP_SIEM_FORMAT||'ecs';
const interval=Number(process.env.TRAP_SIEM_INTERVAL_MS||5000);
if(!endpoint){console.error('TRAP_SIEM_URL is required');process.exit(2);}
const url=new URL(endpoint);
if(url.protocol!=='https:'&&!['localhost','127.0.0.1','::1'].includes(url.hostname)){console.error('SIEM endpoint must use HTTPS except on loopback');process.exit(2);}
if(!['ecs','cef'].includes(format)){console.error('TRAP_SIEM_FORMAT must be ecs or cef');process.exit(2);}
await mkdir(dirname(state),{recursive:true,mode:0o700});
async function once(){
 let offset=0;try{offset=Number((await readFile(state,'utf8')).trim())||0;}catch(e){if(e.code!=='ENOENT')throw e;}
 let data;try{data=await readFile(source);}catch(e){if(e.code==='ENOENT')return;throw e;}
 if(offset>data.length)offset=0;
 const rest=data.subarray(offset).toString('utf8'),lines=rest.split('\n');
 for(let i=0;i<lines.length-1;i++){
  const line=lines[i],lineBytes=Buffer.byteLength(line+'\\n');
  if(!line){offset+=lineBytes;await writeFile(state,String(offset),{mode:0o600});continue;}
  const event=JSON.parse(line),payload=format==='cef'?toCef(event):toEcs(event);
  const response=await fetch(url,{method:'POST',headers:{'content-type':format==='cef'?'text/plain':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:format==='cef'?payload:JSON.stringify(payload),signal:AbortSignal.timeout(10000)});
  if(!response.ok)throw new Error('SIEM collector returned HTTP '+response.status);
  offset+=Buffer.byteLength(line+'\n');await writeFile(state,String(offset),{mode:0o600});
 }
}
console.log('Trapman SIEM forwarder active; format='+format);
for(;;){try{await once();}catch(e){console.error('forward failed:',e.message);}await new Promise(r=>setTimeout(r,interval));}
