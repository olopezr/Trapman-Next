import {test} from 'node:test';
import assert from 'node:assert/strict';
import {toEcs,toCef} from '../src/siem/format.js';
const event={occurred_at:'2027-01-01T00:00:00.000Z',sensor_id:'sensor-a',session_id:'s1',source:{ip:'192.0.2.1',user_agent:'curl'},request:{method:'GET',path:'/actuator/env',status:404},activity:{blocked:true,authenticated_decoy:false,techniques:[{id:'T1190',name:'exploit public-facing application',confidence:0.6}]}};
test('ECS formatter preserves structured defensive signals',()=>{const x=toEcs(event);assert.equal(x.source.ip,'192.0.2.1');assert.equal(x.threat.technique[0].id,'T1190');});
test('CEF formatter escapes delimiters and includes technique identifiers',()=>{const x=toCef(event);assert.ok(x.startsWith('CEF:0|'));assert.ok(x.includes('T1190'));assert.ok(x.includes('\\|')===false);});
