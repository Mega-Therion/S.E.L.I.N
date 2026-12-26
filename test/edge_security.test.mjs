import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import net from 'node:net';
import { handle, resetRateLimits, createRateLimiter, MAX_BODY_BYTES } from '../index.mjs';

beforeEach(() => resetRateLimits());

async function withServer(fn) {
  const server = createServer(handle);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    return await fn(server.address().port);
  } finally {
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
}

// Raw HTTP/1.1 request so the Host header can be set to a value fetch would never send.
function rawRequest(port, requestText) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => sock.write(requestText));
    let data = '';
    sock.on('data', (d) => { data += d; });
    sock.on('end', () => resolve(data));
    sock.on('close', () => resolve(data));
    sock.on('error', reject);
    setTimeout(() => { sock.destroy(); resolve(data); }, 5000).unref();
  });
}

const statusOf = (raw) => Number(raw.split(' ')[1]);

test('malformed Host header gets 400 and the server keeps serving', async () => {
  await withServer(async (port) => {
    const bad = await rawRequest(port, 'GET /api/archon/status HTTP/1.1\r\nHost: [\r\nConnection: close\r\n\r\n');
    assert.equal(statusOf(bad), 400, bad);
    assert.match(bad, /malformed request URL or Host header/);
    const good = await rawRequest(port, 'GET /api/archon/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n');
    assert.equal(statusOf(good), 200, good);
    const again = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(again.status, 200);
  });
});

test('body of exactly 64 KiB is accepted; 64 KiB + 1 is refused with 413', async () => {
  assert.equal(MAX_BODY_BYTES, 65536);
  await withServer(async (port) => {
    const base = `http://127.0.0.1:${port}/api/archon/verify`;
    const core = JSON.stringify({ V: 0.9, J: 0.1 });
    const exact = core + ' '.repeat(MAX_BODY_BYTES - Buffer.byteLength(core));
    assert.equal(Buffer.byteLength(exact), 65536);
    const ok = await fetch(base, { method: 'POST', body: exact });
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).passed, true);

    const over = exact + ' ';
    const big = await fetch(base, { method: 'POST', body: over });
    assert.equal(big.status, 413);
    assert.match((await big.json()).error, /exceeds 65536 bytes/);

    const huge = await fetch(base, { method: 'POST', body: 'x'.repeat(20 * 1024 * 1024) });
    assert.equal(huge.status, 413);

    const after = await fetch(base, { method: 'POST', body: core });
    assert.equal(after.status, 200);
  });
});

test('security headers are present and CORS stays open', async () => {
  await withServer(async (port) => {
    const base = `http://127.0.0.1:${port}`;
    for (const res of [
      await fetch(`${base}/`),
      await fetch(`${base}/api/archon/status`),
      await fetch(`${base}/nope`),
      await fetch(`${base}/api/archon/verify`, { method: 'OPTIONS' }),
    ]) {
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
      assert.match(res.headers.get('content-security-policy'), /default-src 'none'/);
      assert.match(res.headers.get('content-security-policy'), /frame-ancestors 'none'/);
      assert.equal(res.headers.get('access-control-allow-origin'), '*');
    }
    const api = await fetch(`${base}/api/archon/status`);
    assert.match(api.headers.get('content-type'), /application\/json/);
  });
});

test('burst over the per-IP limit gets 429 with Retry-After; other IPs are unaffected', async () => {
  const prev = process.env.SELIN_RATE_LIMIT;
  process.env.SELIN_RATE_LIMIT = '5';
  try {
    await withServer(async (port) => {
      const base = `http://127.0.0.1:${port}/api/archon/status`;
      const codes = [];
      for (let i = 0; i < 7; i++) codes.push((await fetch(base, { headers: { 'x-forwarded-for': '203.0.113.7' } })).status);
      assert.deepEqual(codes, [200, 200, 200, 200, 200, 429, 429]);
      const limited = await fetch(base, { headers: { 'x-forwarded-for': '203.0.113.7' } });
      assert.equal(limited.status, 429);
      assert.ok(Number(limited.headers.get('retry-after')) >= 1);
      assert.equal(limited.headers.get('x-ratelimit-limit'), '5');
      assert.equal((await limited.json()).error, 'rate limit exceeded');
      const other = await fetch(base, { headers: { 'x-forwarded-for': '203.0.113.8' } });
      assert.equal(other.status, 200);
    });
  } finally {
    if (prev === undefined) delete process.env.SELIN_RATE_LIMIT; else process.env.SELIN_RATE_LIMIT = prev;
  }
});

test('rate limiter: window resets, env configures it, and the key map stays bounded', () => {
  let t = 0;
  const rl = createRateLimiter({ limit: 2, windowMs: 1000, maxKeys: 3, now: () => t });
  assert.equal(rl.check('a').allowed, true);
  assert.equal(rl.check('a').allowed, true);
  const third = rl.check('a');
  assert.equal(third.allowed, false);
  assert.equal(third.retryAfter, 1);
  t = 1000;
  assert.equal(rl.check('a').allowed, true);

  for (let i = 0; i < 50; i++) rl.check(`k${i}`);
  assert.ok(rl.size() <= 3, `size ${rl.size()}`);

  const saved = process.env.SELIN_RATE_LIMIT;
  delete process.env.SELIN_RATE_LIMIT;
  const def = createRateLimiter();
  assert.equal(def.check('x').limit, 120);
  process.env.SELIN_RATE_LIMIT = '7';
  assert.equal(def.check('x').limit, 7);
  if (saved === undefined) delete process.env.SELIN_RATE_LIMIT; else process.env.SELIN_RATE_LIMIT = saved;
});
