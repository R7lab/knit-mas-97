import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  classifyVerdict,
  xmlEscape,
  createApp,
  ALLOWLISTED_HOSTS,
  DRAWER_CAPACITY,
  OUTBOUND_GATEWAY_HEADERS,
} from '../server.mjs';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'knitmas97-test-'));
}

async function startTestServer(options = {}) {
  const dataDir = options.dataDir || makeTempDir();
  const app = createApp({
    dataDir,
    useConnectorDiscover: false,
    gatewayBaseUrl: 'http://sprite.internal/v1/gateway/custom_api/test-id',
    ...options,
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    dataDir,
    app,
    close: () => new Promise((resolve) => app.server.close(resolve)),
  };
}

function mockJsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('classifyVerdict strictly distinguishes NICE, NAUGHTY, and UNRATED', () => {
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'X25519MLKEM768' }), 'NICE');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'SecP256r1MLKEM768' }), 'NICE');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'X25519_kyber768' }), 'NICE');

  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'X25519' }), 'NAUGHTY');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'secp256r1' }), 'NAUGHTY');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'prime256v1' }), 'NAUGHTY');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'P-384' }), 'NAUGHTY');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'ffdhe2048' }), 'NAUGHTY');

  assert.equal(classifyVerdict({ ok: false, selectedGroup: 'X25519MLKEM768' }), 'UNRATED');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: '' }), 'UNRATED');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: null }), 'UNRATED');
  assert.equal(classifyVerdict({ ok: true, selectedGroup: 'MYSTERY_GROUP_99' }), 'UNRATED');
  assert.equal(classifyVerdict(null), 'UNRATED');
});

test('xmlEscape neutralizes HTML/SVG/script injection characters', () => {
  const escaped = xmlEscape('<script>alert("x&\'y")</script>');
  assert.equal(escaped, '&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;');
  assert.ok(!escaped.includes('<'));
  assert.ok(!escaped.includes('>'));
});

test('OUTBOUND_GATEWAY_HEADERS never sets Authorization or Cookie', () => {
  const keys = Object.keys(OUTBOUND_GATEWAY_HEADERS).map((k) => k.toLowerCase());
  assert.ok(!keys.includes('authorization'));
  assert.ok(!keys.includes('cookie'));
  assert.equal(Object.isFrozen(OUTBOUND_GATEWAY_HEADERS), true);
});

test('GET / serves HTML with strict SHA-256 CSP and zero external CDNs', async () => {
  const ctx = await startTestServer();
  try {
    const resp = await fetch(`${ctx.baseUrl}/`);
    assert.equal(resp.status, 200);
    const csp = resp.headers.get('content-security-policy') || '';
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'sha256-/);
    assert.equal(resp.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(resp.headers.get('referrer-policy'), 'no-referrer');
    const html = await resp.text();
    assert.ok(!/https?:\/\/fonts\.googleapis|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare/i.test(html));
    assert.ok(html.includes('KNIT-MAS 97™'));
    assert.ok(html.includes('UNRAVEL YARN!!!'));
    assert.ok(html.includes('VIEW SOURCE OF CHRISTMAS MAGIC'));
  } finally {
    await ctx.close();
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  }
});

test('GET /api/health redacts internal URLs and secrets', async () => {
  const ctx = await startTestServer();
  try {
    const resp = await fetch(`${ctx.baseUrl}/api/health`);
    assert.equal(resp.status, 200);
    const body = await resp.json();
    assert.equal(body.ok, true);
    assert.equal(body.service, 'knit-mas-97');
    assert.equal(body.drawerCapacity, 97);
    assert.equal(body.outboundAuthHeaderSetByApp, false);
    assert.deepEqual(body.allowlistedHosts, ALLOWLISTED_HOSTS);
    const serialized = JSON.stringify(body);
    assert.ok(!serialized.includes('sprite.internal'));
    assert.ok(!serialized.includes('/home/sprite'));
    assert.ok(!serialized.includes('Bearer'));
  } finally {
    await ctx.close();
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  }
});

test('POST /api/knit rejects non-allowlisted hosts with HTTP 400', async () => {
  let called = false;
  const ctx = await startTestServer({
    fetchFn: async () => {
      called = true;
      return mockJsonResponse({});
    },
  });
  try {
    for (const badHost of ['evil.example', 'https://cloudflare.com', '127.0.0.1', 'cloudflare.com:443', 'google.com', '']) {
      const resp = await fetch(`${ctx.baseUrl}/api/knit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: badHost }),
      });
      assert.equal(resp.status, 400, `expected 400 for ${badHost}`);
    }
    assert.equal(called, false);
  } finally {
    await ctx.close();
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  }
});

test('POST /api/knit handles NICE, NAUGHTY, and never records UNRATED failures', async () => {
  let mode = 'NICE';
  let sawAuthHeader = false;
  const ctx = await startTestServer({
    fetchFn: async (_url, opts) => {
      const headers = opts?.headers || {};
      if (Object.keys(headers).some((k) => /^authorization$/i.test(k))) {
        sawAuthHeader = true;
      }
      if (opts?.redirect !== 'manual') {
        throw new Error('redirect must be manual');
      }
      if (mode === 'NICE') {
        return mockJsonResponse({
          ok: true,
          livePqc: {
            ok: true,
            selectedGroup: 'X25519MLKEM768',
            protocol: 'TLSv1.3',
            cipher: 'TLS_AES_256_GCM_SHA384',
            probedAt: '2026-12-29T21:00:00Z',
          },
          liveVault: {
            ok: true,
            network: 'stellar:testnet',
            protocolVersion: 30,
            ledgerSequence: 6511026,
            syncedAt: '2026-12-29T21:00:00Z',
          },
        });
      }
      if (mode === 'NAUGHTY') {
        return mockJsonResponse({
          ok: true,
          livePqc: {
            ok: true,
            selectedGroup: 'X25519',
            protocol: 'TLSv1.3',
            cipher: 'TLS_AES_128_GCM_SHA256',
            probedAt: '2026-12-29T21:01:00Z',
          },
          liveVault: { ok: false },
        });
      }
      if (mode === 'FAIL_HTTP') {
        return mockJsonResponse({ error: 'boom' }, 502);
      }
      return new Response('', { status: 302, headers: { Location: 'https://evil.example' } });
    },
  });
  try {
    // NICE
    let r = await fetch(`${ctx.baseUrl}/api/knit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'fly-client-ip': '203.0.113.9' },
      body: JSON.stringify({ host: 'cloudflare.com' }),
    });
    assert.equal(r.status, 200);
    let d = await r.json();
    assert.equal(d.verdict, 'NICE');
    assert.equal(d.selectedGroup, 'X25519MLKEM768');
    assert.equal(d.stellarWeather.patternSeed, 6511026 % 8);
    assert.equal(d.outboundAuthHeaderSetByApp, false);
    assert.equal(d.drawerRecorded, true);
    assert.equal(d.drawerCount, 1);

    // NAUGHTY (no weather)
    mode = 'NAUGHTY';
    r = await fetch(`${ctx.baseUrl}/api/knit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'fly-client-ip': '203.0.113.9' },
      body: JSON.stringify({ host: 'github.com' }),
    });
    d = await r.json();
    assert.equal(d.verdict, 'NAUGHTY');
    assert.equal(d.stellarWeather, null);
    assert.equal(d.drawerRecorded, true);
    assert.equal(d.drawerCount, 2);

    // FAIL_HTTP -> UNRATED, not persisted
    mode = 'FAIL_HTTP';
    r = await fetch(`${ctx.baseUrl}/api/knit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'fly-client-ip': '203.0.113.9' },
      body: JSON.stringify({ host: 'fly.io' }),
    });
    d = await r.json();
    assert.equal(d.verdict, 'UNRATED');
    assert.equal(d.drawerRecorded, false);
    assert.equal(d.drawerCount, 2);

    // 302 redirect blocked -> UNRATED, not persisted
    mode = 'REDIRECT';
    r = await fetch(`${ctx.baseUrl}/api/knit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'fly-client-ip': '203.0.113.9' },
      body: JSON.stringify({ host: 'stellar.org' }),
    });
    d = await r.json();
    assert.equal(d.verdict, 'UNRATED');
    assert.equal(d.failureCategory, 'upstream_redirect_blocked');
    assert.equal(d.drawerCount, 2);

    // Confirm zero client IPs stored in NVMe drawer.jsonl
    const rawFile = fs.readFileSync(path.join(ctx.dataDir, 'drawer.jsonl'), 'utf8');
    assert.ok(!rawFile.includes('203.0.113.9'));
    assert.equal(sawAuthHeader, false);
  } finally {
    await ctx.close();
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  }
});

test('POST /api/knit enforces per-IP rate limiting (429 + Retry-After)', async () => {
  const ctx = await startTestServer({
    rateLimitKnit: 2,
    fetchFn: async () =>
      mockJsonResponse({
        ok: true,
        livePqc: { ok: true, selectedGroup: 'X25519', protocol: 'TLSv1.3' },
        liveVault: { ok: false },
      }),
  });
  try {
    for (let i = 0; i < 2; i += 1) {
      const r = await fetch(`${ctx.baseUrl}/api/knit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'fly-client-ip': '198.51.100.7' },
        body: JSON.stringify({ host: 'github.com' }),
      });
      assert.equal(r.status, 200);
    }
    const blocked = await fetch(`${ctx.baseUrl}/api/knit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'fly-client-ip': '198.51.100.7' },
      body: JSON.stringify({ host: 'github.com' }),
    });
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers.get('retry-after')) >= 1);
  } finally {
    await ctx.close();
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  }
});

test('drawer enforces bounded FIFO capacity of 97 records', async () => {
  const ctx = await startTestServer({
    rateLimitKnit: 200,
    fetchFn: async () =>
      mockJsonResponse({
        ok: true,
        livePqc: { ok: true, selectedGroup: 'X25519MLKEM768', protocol: 'TLSv1.3' },
        liveVault: { ok: true, ledgerSequence: 100 },
      }),
  });
  try {
    for (let i = 0; i < DRAWER_CAPACITY + 5; i += 1) {
      const host = ALLOWLISTED_HOSTS[i % ALLOWLISTED_HOSTS.length];
      const r = await fetch(`${ctx.baseUrl}/api/knit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host }),
      });
      assert.equal(r.status, 200);
    }
    const dr = await (await fetch(`${ctx.baseUrl}/api/drawer`)).json();
    assert.equal(dr.drawerCount, DRAWER_CAPACITY);
    assert.equal(dr.drawerFull, true);
    assert.equal(dr.items.length, DRAWER_CAPACITY);
  } finally {
    await ctx.close();
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  }
});
