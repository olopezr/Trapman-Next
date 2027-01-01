import { mkdir, appendFile, stat, chmod } from 'node:fs/promises';
import { join } from 'node:path';
import { endLine } from '../capture.js';
export class EventSpool {
  constructor({dir,maxBytes=64*1024*1024,maxQueue=4096}={}) { this.dir=dir;this.maxBytes=maxBytes;this.maxQueue=maxQueue;this.queue=[];this.writing=null;this.dropped=0;this.bytes=0;this.queuedBytes=0; }
  async load(){await mkdir(this.dir,{recursive:true,mode:0o700});try{await chmod(join(this.dir,'events.jsonl'),0o600);await endLine(join(this.dir,'events.jsonl'));}catch(e){if(e.code!=='ENOENT')throw e;}try{this.bytes=(await stat(join(this.dir,'events.jsonl'))).size;}catch(e){if(e.code!=='ENOENT')throw e;}}
  push(event){if(this.queue.length>=this.maxQueue){this.dropped++;return false;}const line=JSON.stringify(event)+'\n';if(this.bytes+this.queuedBytes+Buffer.byteLength(line)>this.maxBytes){this.dropped++;return false;}this.queue.push(line);this.queuedBytes+=Buffer.byteLength(line);this.writing??=this.drain();return true;}
  async drain(){while(this.queue.length){const batch=this.queue.splice(0,128).join('');this.queuedBytes-=Buffer.byteLength(batch);try{await appendFile(join(this.dir,'events.jsonl'),batch,{mode:0o600});this.bytes+=Buffer.byteLength(batch);}catch(e){this.dropped+=batch.split('\n').length-1;}}this.writing=null;}
  stats(){return {bytes:this.bytes,queued:this.queue.length,queuedBytes:this.queuedBytes,dropped:this.dropped,maxBytes:this.maxBytes};}
}
