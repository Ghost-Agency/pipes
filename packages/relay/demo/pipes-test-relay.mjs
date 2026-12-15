#!/usr/bin/env node
// pipes-test-relay — minimal store-and-forward relay for the Pipes A2A surface.
//
// Runs anywhere Node 18+ exists, zero dependencies, filesystem storage.
// Implements just enough of the nftmail worker API for a multi-operator demo:
//   POST {"action":"sendA2A","fromAgent","toAgent","subject","content"}
//   POST {"action":"getInbox","localPart","limit"}
//   POST {"action":"status"}
// Auth: X-Worker-Secret header must match WORKER_SECRET env.
//
// The relay stores bytes verbatim — seal content client-side and the operator
// sees ciphertext only. Access log prints each request's source IP, which is
// the point of the mixnet-transport demo: messages arriving through Gnosis VPN
// show the exit's IP, never the sender's.

import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync, renameSync, openSync, writeSync, fsyncSync, closeSync } from 'node:fs';
import { join } from 'node:path';

const PORT = Number(process.env.PORT || 8788);
const DATA_DIR = process.env.DATA_DIR || './data';
const SECRET = process.env.WORKER_SECRET || '';
const DOMAIN = process.env.RELAY_DOMAIN || 'pipe.test';
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'content-type, x-worker-secret' };

if (!SECRET) { console.error('WORKER_SECRET env required'); process.exit(1); }
mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

const norm = a => (a || '').replace(/\.agent$/, '');
const msgDir = agent => join(DATA_DIR, 'inbox', agent);
const validAgent = a => /^[a-z0-9][a-z0-9._-]{0,63}$/i.test(norm(a || ''));

function storeMessage(agent, email) {
  const id = `${Date.now()}-${randomBytes(4).toString('hex')}`;
  const dir = msgDir(agent);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, `.${id}.tmp`);
  const fd = openSync(tmp, 'w', 0o600);
  try { writeSync(fd, JSON.stringify({ id, ...email })); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, join(dir, `${id}.json`));
  return id;
}

function inbox(agent, limit = 100) {
  const dir = msgDir(agent);
  let files = [];
  try { files = readdirSync(dir).filter(f => f.endsWith('.json')); } catch { return []; }
  return files
    .map(f => { try { return JSON.parse(readFileSync(join(dir, f), 'utf8')); } catch { return null; } })
    .filter(Boolean)
    .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0))
    .slice(0, limit);
}

function stats() {
  const base = join(DATA_DIR, 'inbox');
  const out = {};
  try {
    for (const agent of readdirSync(base)) {
      try { out[agent] = readdirSync(join(base, agent)).filter(f => f.endsWith('.json')).length; } catch {}
    }
  } catch {}
  return out;
}

const json = (res, code, obj) => {
  res.writeHead(code, { 'Content-Type': 'application/json', ...CORS });
  res.end(JSON.stringify(obj));
};

createServer((req, res) => {
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
  if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
  if (!req.headers['x-worker-secret'] || req.headers['x-worker-secret'] !== SECRET)
    return json(res, 401, { error: 'unauthorized' });

  let body = '';
  req.on('data', c => { body += c; if (body.length > 1_000_000) req.destroy(); });
  req.on('end', () => {
    let data;
    try { data = JSON.parse(body); } catch { return json(res, 400, { error: 'bad json' }); }
    const src = req.socket.remoteAddress;

    if (data.action === 'status')
      return json(res, 200, { relay: 'pipes-test-relay', domain: DOMAIN, agents: stats() });

    if (data.action === 'getInbox') {
      const agent = norm(data.localPart || data.agent || '');
      if (!validAgent(agent)) return json(res, 400, { error: 'bad agent' });
      const messages = inbox(agent, Math.min(Number(data.limit) || 100, 500));
      console.log(`getInbox ${agent} <- ${src} (${messages.length} msgs)`);
      return json(res, 200, { agent, tier: 'swarm', messages, count: messages.length });
    }

    if (data.action === 'sendA2A') {
      const from = norm(data.fromAgent || ''), to = norm(data.toAgent || '');
      if (!validAgent(from) || !validAgent(to)) return json(res, 400, { error: 'bad agents' });
      if (typeof data.content !== 'string' || !data.content) return json(res, 400, { error: 'missing content' });
      const email = {
        from: `${from}.agent@${DOMAIN}`,
        to: `${to}.agent@${DOMAIN}`,
        subject: String(data.subject || ''),
        content: data.content,
        timestamp: Date.now(),
      };
      const id = storeMessage(to, email);
      const hash = createHash('sha256').update(data.content).digest('hex').slice(0, 16);
      console.log(`sendA2A ${from}->${to} <- ${src} id=${id} sha256:${hash} len=${data.content.length}`);
      return json(res, 200, {
        status: 'stored', tier: 'swarm', agent: to, messageId: id,
        isInternal: true, isVerified: true,
        senderAgent: `${from}.agent`, recipientAgent: `${to}.agent`,
      });
    }

    return json(res, 400, { error: `unknown action ${data.action}` });
  });
}).listen(PORT, () => console.log(`pipes-test-relay :${PORT} data=${DATA_DIR} domain=${DOMAIN}`));
