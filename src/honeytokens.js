import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
export class Honeytokens {
  constructor(secret){this.secret=Buffer.from(String(secret));}
  issue(scope='generic'){const nonce=randomBytes(12).toString('hex');const mac=createHmac('sha256',this.secret).update(scope+':'+nonce).digest('hex').slice(0,24);return 'ht_'+scope.replace(/[^a-z0-9_-]/gi,'_').slice(0,20)+'_'+nonce+'_'+mac;}
  inspect(token){const m=/^ht_([a-z0-9_-]{1,20})_([a-f0-9]{24})_([a-f0-9]{24})$/i.exec(String(token));if(!m)return {valid:false};const expected=createHmac('sha256',this.secret).update(m[1]+':'+m[2]).digest('hex').slice(0,24);const a=Buffer.from(expected),b=Buffer.from(m[3]);return {valid:a.length===b.length&&timingSafeEqual(a,b),scope:m[1]};}
}
