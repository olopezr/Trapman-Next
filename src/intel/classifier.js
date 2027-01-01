import { mapTechniques } from './attack-map.js';
const BOT = /(?:python-requests|curl|wget|go-http-client|httpx|aiohttp|masscan|nmap|zgrab)/i;
const AI = /(?:gptbot|claudebot|perplexity|openai|anthropic|artificial.?intelligence|agent)/i;
export function classifyVisitor(events) {
  const list = Array.isArray(events) ? events : [events];
  const ua = String(list.at(-1)?.ua || '');
  const paths = list.map(e => String(e.path || ''));
  const gaps = list.slice(1).map((e,i) => Number(e.ts)-Number(list[i].ts)).filter(n=>Number.isFinite(n)&&n>=0);
  const unique = new Set(paths).size, burst = gaps.length ? gaps.filter(n=>n<500).length/gaps.length : 0;
  let kind='unknown', confidence=0.25, reasons=[];
  if (AI.test(ua)) { kind='declared-ai-crawler'; confidence=0.96; reasons.push('user-agent declares an AI crawler'); }
  else if (BOT.test(ua) || burst>0.8) { kind='automation-or-script'; confidence=BOT.test(ua)?0.9:0.68; reasons.push('automation-like user agent or request cadence'); }
  else if (unique>=5 && gaps.some(n=>n>=2500&&n<=90000)) { kind='interactive-explorer'; confidence=0.58; reasons.push('varied paths and human-like pauses'); }
  else reasons.push('insufficient behavioral evidence');
  const techniques=[...new Map(list.flatMap(mapTechniques).map(t=>[t.id,t])).values()];
  return {kind,confidence,reasons,techniques,observations:{requests:list.length,uniquePaths:unique,rapidRequestRatio:Number(burst.toFixed(2))}};
}
