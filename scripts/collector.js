import { mkdir, appendFile } from 'node:fs/promises';
import { createCollector } from '../src/federation/collector.js';
const secret=process.env.TRAP_FEDERATION_SECRET;
const host=process.env.TRAP_COLLECTOR_HOST||'127.0.0.1';
const port=Number(process.env.TRAP_COLLECTOR_PORT||9192);
const dir=process.env.TRAP_COLLECTOR_DIR||'data/federation';
if(!secret){console.error('TRAP_FEDERATION_SECRET is required');process.exit(2);}
await mkdir(dir,{recursive:true,mode:0o700});
const server=createCollector({secret,onBatch:events=>appendFile(dir+'/events.jsonl',events.map(e=>JSON.stringify(e)).join('\n')+'\n',{mode:0o600})});
server.listen(port,host,()=>console.log('Trapman federation collector listening on '+host+':'+port));
