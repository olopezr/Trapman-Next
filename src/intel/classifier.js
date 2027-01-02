import { requestTechniques } from './attack-map.js';
import { analyzeSessionBehavior } from './session-behavior.js';
import { profileOf } from './agent-signals.js';
import { likeAgent } from '../diagnosis.js';
const BOT = /(?:python-requests|curl|wget|go-http-client|httpx|aiohttp|masscan|nmap|zgrab)/i;
// Match identifiable crawler products, not broad vendor or generic "agent" words.
const AI_CRAWLER = /(?:gptbot|oai-searchbot|claudebot|claude-searchbot|perplexitybot|anthropic-ai|amazonbot|bytespider|meta-externalagent|ccbot|youbot)/i;
// `profile` holds the running counts of a session whose older events are gone (agent-signals.js).
export function classifyVisitor(events, profile = null) {
  // Treat malformed inputs as absent telemetry; never let one bad row break a session.
  const list = (Array.isArray(events) ? events : [events])
    .filter((event) => event && typeof event === 'object' && !Array.isArray(event));
  const userAgents = list.map((event) => String(event.ua || '')).filter(Boolean);
  const aiCrawler = userAgents.some((ua) => AI_CRAWLER.test(ua));
  const scriptedClient = userAgents.some((ua) => BOT.test(ua));
  const mcpClient = list.some((event) => event.mcp_method);
  const paths = list.map((event) => String(event.path || ''));
  // Sort valid timestamps before measuring cadence: ingestion order can differ from event time.
  const timestamps = list
    .map((event) => event.ts)
    .filter((value) => value !== null && value !== undefined && value !== '')
    .map(Number)
    .filter((ts) => Number.isFinite(ts))
    .sort((a, b) => a - b);
  const gaps = timestamps.slice(1).map((ts, index) => ts - timestamps[index]).filter((n) => n >= 0);
  const unique = new Set(paths).size;
  const burst = gaps.length ? gaps.filter((n) => n < 500).length / gaps.length : 0;
  const seen = profile ?? profileOf(list);
  const followed = seen.followed.size, missShare = seen.requests ? seen.notFound / seen.requests : 0;
  let kind = 'unknown', confidence = 0.25, reasons = [];
  if (aiCrawler) {
    kind = 'declared-ai-crawler'; confidence = 0.96;
    reasons.push('a session user-agent matches a known AI crawler identifier');
  } else if (mcpClient) {
    kind = 'mcp-client'; confidence = 0.85;
    reasons.push('the session spoke the Model Context Protocol to the decoy server');
  } else if (likeAgent(followed, seen.thinks, seen.tools.size, seen.attacks.size)) {
    // What it does outweighs what it calls itself: agents often work through curl or Python.
    kind = 'agent-or-hands-on'; confidence = seen.adapted ? 0.8 : 0.7;
    reasons.push(followed >= 3 ? 'followed leaked tokens to further hosts, with pauses to read in between' : 'pauses to think, changes tools and varies its attacks');
    if (seen.adapted) reasons.push('got past a refusal by asking another way');
    reasons.push('a person working by hand looks the same');
  } else if (followed >= 3) {
    kind = 'clue-following-script'; confidence = 0.75;
    reasons.push('followed leaked tokens to further hosts without pausing to read');
  } else if (seen.requests >= 50 && missShare > 0.6) {
    kind = 'wordlist-scan'; confidence = 0.85;
    reasons.push('most of many requests hit nothing');
  } else if (scriptedClient || burst > 0.8) {
    kind = 'automation-or-script'; confidence = scriptedClient ? 0.9 : 0.68;
    reasons.push(scriptedClient ? 'a session user-agent matches a known scripting or scanning client' : 'request cadence is strongly automation-like');
  } else if (unique >= 5 && gaps.some((n) => n >= 2500 && n <= 90000)) {
    kind = 'interactive-explorer'; confidence = 0.58;
    reasons.push('varied paths and human-like pauses');
  } else reasons.push('insufficient behavioral evidence');
  const behavior = analyzeSessionBehavior(list);
  // Everything seen in the session; an event reports only its own request (requestTechniques).
  const techniques = [...new Map(list.flatMap((event) => requestTechniques(event, behavior)).map((t) => [t.id, t])).values()];
  return {
    kind, confidence, reasons, techniques, behavior,
    observations: {
      requests: list.length,
      uniquePaths: unique,
      rapidRequestRatio: Number(burst.toFixed(2)),
      userAgentSamples: userAgents.length,
      matchedAiCrawler: aiCrawler,
      matchedScriptedClient: scriptedClient,
      usedMcp: mcpClient,
      followedHosts: followed,
      thinkPauses: seen.thinks,
      clients: seen.tools.size,
      adaptations: seen.adapted
    }
  };
}
