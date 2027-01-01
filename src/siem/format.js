export function toEcs(event) {
  return {
    '@timestamp':event.occurred_at,event:{kind:'alert',category:['intrusion_detection'],type:['info'],dataset:'trapman.honeypot'},
    observer:{name:event.sensor_id,type:'honeypot'},
    source:{ip:event.source?.ip},user_agent:{original:event.source?.user_agent},
    http:{request:{method:event.request?.method,referrer:undefined},response:{status_code:event.request?.status}},
    url:{path:event.request?.path},
    threat:{technique:(event.activity?.techniques||[]).map(t=>({id:t.id,name:t.name,confidence:t.confidence}))},
    labels:{trapman_session:event.session_id,decoy_authenticated:!!event.activity?.authenticated_decoy,blocked:!!event.activity?.blocked}
  };
}
export function toCef(event) {
  const esc=v=>String(v??'').replace(/\\/g,'\\\\').replace(/\|/g,'\\|').replace(/=/g,'\\=').replace(/[\r\n]/g,' ');
  const t=(event.activity?.techniques||[]).map(x=>x.id).join(',');
  return ['CEF:0','Trapman','Trapman Next','1.1','100','Honeypot interaction','5',
    `src=${esc(event.source?.ip)}`,`request=${esc(event.request?.method+' '+event.request?.path)}`,
    `suser=${esc(event.session_id)}`,`cs1=${esc(t)}`,`cs1Label=ATT&CK techniques`].join('|');
}
