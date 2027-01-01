import { loadConfig, loadSecret } from '../src/config.js';
import { Honeytokens } from '../src/honeytokens.js';
const [command, value='generic'] = process.argv.slice(2);
if(!['issue','inspect'].includes(command)){console.error('usage: npm run honeytoken -- issue [scope] | inspect [token]');process.exit(2);}
const h=new Honeytokens(loadSecret(loadConfig()));
if(command==='issue'){console.log(h.issue(value));}
else {const result=h.inspect(value);console.log(JSON.stringify(result));if(!result.valid)process.exitCode=1;}
