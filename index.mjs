import { createServer } from 'http';
import { pathToFileURL } from 'url';
import { evaluate, CHIRAL_FLOOR, SOVEREIGN_CEILING, MIRROR_GAP_MIN } from './gate.mjs';

const PORT = process.env.PORT || 3000;

// Request bodies above this many bytes are refused with 413. Matches the 64 KiB DefaultBodyLimit of the Rust server.
export const MAX_BODY_BYTES = 64 * 1024;

// Response headers applied to every edge response. CORS stays open ('*') on purpose: the edge is a stateless
// formula endpoint and holds no session or cookie.
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  // The gate page carries one inline <style> block and loads nothing else.
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

function applySecurityHeaders(res) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
}

function send(res, code, body, extraHeaders = {}) {
  res.writeHead(code, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(body));
}

const GATE_PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SELIN</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#070b12;color:#e8eef8;font:18px system-ui}
main{max-width:38rem;padding:2rem}
h1{font-weight:500;letter-spacing:.14em}
code{color:#d9b36c}
p{line-height:1.5}
</style>
</head>
<body>
<main>
<h1>SELIN</h1>
<p><code>chi = sqrt((V^2 + (1 - J)^2) / 2)</code></p>
<p>Floor ${CHIRAL_FLOOR}</p>
<p>This screen is the gate. The scores are checked at the API.</p>
</main>
</body>
</html>`;

function sendHtml(res, code, html) {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

// Per-IP fixed-window rate limiter.
// Scope: the counters live in this process's memory. On a stateless serverless runtime (Vercel) each warm
// instance keeps its own counters, so the limit is per instance, not a global quota across all instances.
// Configure with SELIN_RATE_LIMIT (requests per window, default 120) and SELIN_RATE_WINDOW_MS (default 60000).
// The map is bounded by SELIN_RATE_MAX_KEYS (default 10000): expired windows are pruned first, then the
// oldest entries are evicted, so memory cannot grow without bound.
export function createRateLimiter({ limit, windowMs, maxKeys, now = Date.now } = {}) {
  const buckets = new Map();
  const cfg = () => ({
    limit: positiveInt(limit ?? process.env.SELIN_RATE_LIMIT, 120),
    windowMs: positiveInt(windowMs ?? process.env.SELIN_RATE_WINDOW_MS, 60_000),
    maxKeys: positiveInt(maxKeys ?? process.env.SELIN_RATE_MAX_KEYS, 10_000),
  });
  function prune(t, maxKeys) {
    for (const [key, b] of buckets) if (b.resetAt <= t) buckets.delete(key);
    while (buckets.size >= maxKeys) {
      const oldest = buckets.keys().next().value;
      buckets.delete(oldest);
    }
  }
  return {
    check(key) {
      const { limit, windowMs, maxKeys } = cfg();
      const t = now();
      let b = buckets.get(key);
      if (!b || b.resetAt <= t) {
        if (!b && buckets.size >= maxKeys) prune(t, maxKeys);
        b = { count: 0, resetAt: t + windowMs };
        buckets.delete(key);
        buckets.set(key, b);
      }
      b.count += 1;
      const retryAfter = Math.max(1, Math.ceil((b.resetAt - t) / 1000));
      return { allowed: b.count <= limit, limit, remaining: Math.max(0, limit - b.count), retryAfter };
    },
    size() {
      return buckets.size;
    },
    reset() {
      buckets.clear();
    },
  };
}

const limiter = createRateLimiter();
export function resetRateLimits() {
  limiter.reset();
}

// Client key: on Vercel the platform sets x-forwarded-for; otherwise fall back to the socket address.
function clientKey(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

export function handle(req, res) {
  applySecurityHeaders(res);
  // CORS: the edge is a stateless formula endpoint and holds no session, so any origin may call it
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-App-Id');

  const rl = limiter.check(clientKey(req));
  res.setHeader('X-RateLimit-Limit', String(rl.limit));
  res.setHeader('X-RateLimit-Remaining', String(rl.remaining));
  if (!rl.allowed) {
    req.resume();
    send(res, 429, { error: 'rate limit exceeded' }, { 'Retry-After': String(rl.retryAfter) });
    return;
  }

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  // A malformed Host header or request target must not throw out of the handler and crash the process.
  let url;
  try {
    url = new URL(req.url, `http://${req.headers.host ?? 'localhost'}`);
  } catch {
    send(res, 400, { error: 'malformed request URL or Host header' });
    return;
  }

  if (url.pathname === '/' && req.method === 'GET') {
    sendHtml(res, 200, GATE_PAGE);
    return;
  }

  if (url.pathname === '/api/archon/status' || url.pathname === '/api' || url.pathname === '/api/') {
    // This deployment runs the gate formula on scores the caller supplies. It runs no verifier and no model,
    // so it does not claim an armed control loop.
    send(res, 200, {
      app: 'Chyren Archon-SELIN Sovereign Engine',
      platform: 'Vercel Serverless',
      adccl: 'formula-only',
      gate: {
        formula: 'chi = sqrt((V^2 + (1 - J)^2) / 2)',
        checks: ['domain', 'floor', 'mirror', 'components', 'ceiling'],
        floor: CHIRAL_FLOOR,
        ceiling: SOVEREIGN_CEILING,
        mirror_gap_min: MIRROR_GAP_MIN,
        scores: 'supplied by caller',
      },
      timestamp: new Date().toISOString(),
    });
    return;
  }

  if (url.pathname === '/api/archon/verify' && req.method === 'POST') {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      if (tooLarge) return; // already refused; discard the rest without buffering it
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
        send(res, 413, { error: `request body exceeds ${MAX_BODY_BYTES} bytes` }, { Connection: 'close' });
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return;
      const body = Buffer.concat(chunks).toString('utf8');
      let parsed;
      try {
        parsed = JSON.parse(body || '{}');
      } catch (err) {
        send(res, 400, { error: 'request body is not JSON' });
        return;
      }
      // Fail closed: without both scores there is nothing to gate, and no verdict is invented.
      const report = evaluate(parsed.V, parsed.J);
      if (!report.ok) {
        send(res, 422, { passed: false, error: report.error });
        return;
      }
      send(res, 200, {
        run_id: crypto.randomUUID(),
        V: report.v_gate_score,
        J: report.drift_penalty_j,
        chi: report.chiral_invariant,
        mirror_chi: report.mirror_chi,
        signal: report.signal,
        threshold: report.threshold,
        passed: report.passed,
        rejection_reason: report.rejection_reason,
        timestamp: new Date().toISOString(),
      });
    });
    req.on('error', () => {
      if (!res.headersSent) send(res, 400, { error: 'request body could not be read' });
    });
    return;
  }

  send(res, 404, { error: 'Endpoint not found', path: url.pathname });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  createServer(handle).listen(PORT, () => {
    console.log(`Archon-SELIN Vercel Server running on port ${PORT}`);
  });
}
