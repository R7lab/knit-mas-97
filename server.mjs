import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const VERSION = '1.0.0';
export const SERVICE_NAME = 'knit-mas-97';
export const CONNECTOR_NAME = 'flint-canary-audit';
export const DEFAULT_GATEWAY_BASE_URL = 'http://sprite.internal/v1/gateway/custom_api/rvMRHbd0AVosJKRitTMGhg';
export const DRAWER_CAPACITY = 97;

export const ALLOWLISTED_HOSTS = Object.freeze([
  'stellar.org',
  'cloudflare.com',
  'github.com',
  'fly.io',
  'r7ai.xyz',
]);

// Frozen outbound headers: intentionally ZERO Authorization / Cookie / credential headers.
export const OUTBOUND_GATEWAY_HEADERS = Object.freeze({
  Accept: 'application/json',
  'User-Agent': 'knit-mas-97/1.0.0',
});

export const MAX_IN_FLIGHT = 8;
export const MAX_REQUEST_BODY_BYTES = 4 * 1024;
export const MAX_UPSTREAM_BYTES = 128 * 1024;
export const UPSTREAM_TIMEOUT_MS = 8_000;
export const RATE_WINDOW_MS = 60_000;
export const RATE_LIMIT_KNIT_PER_MIN = 10;
export const RATE_LIMIT_READ_PER_MIN = 120;
export const MAX_RATE_BUCKETS = 2000;

const HYBRID_GROUP_RE = /(MLKEM|ML-KEM|KYBER)/i;
const CLASSICAL_GROUP_RE = /^(X25519|X448|secp256r1|secp384r1|secp521r1|prime256v1|P-256|P-384|P-521|ffdhe\d+)$/i;

export const ROASTS = Object.freeze({
  NICE: Object.freeze([
    "X25519 AND ML-KEM? Someone's getting the expensive yarn.",
    'Hybrid key exchange! Finally, a website Grandma can brag about at bingo.',
    'This handshake brought two knitting needles to a one-needle town.',
    'ML-KEM made the handshake. The golden candy cane is yours.',
    'Your key exchange has a post-quantum component. Your sweater has seventeen reindeer.',
    'Grandma detected hybrid crypto and deployed the ceremonial sequins.',
  ]),
  NAUGHTY: Object.freeze([
    'Classical key exchange today? Grandma has older yarn than that fashion choice.',
    'This handshake skipped ML-KEM. The moths have been notified.',
    'Perfectly festive encryption. Zero post-quantum stitches observed.',
    "Your handshake went classical. So did Grandma's choice of punishment.",
    'No hybrid group this time, dear. Enjoy your artisanal lump of coal.',
    'Grandma ordered quantum-resistant yarn. This handshake brought regular wool.',
  ]),
  UNRATED: Object.freeze([
    'The knitting machine ate the evidence. Grandma refuses to invent a verdict.',
  ]),
});

export function classifyVerdict(livePqc) {
  if (!livePqc || typeof livePqc !== 'object' || livePqc.ok !== true) {
    return 'UNRATED';
  }
  if (typeof livePqc.selectedGroup !== 'string') {
    return 'UNRATED';
  }
  const group = livePqc.selectedGroup.trim();
  if (!group || group.length > 64) {
    return 'UNRATED';
  }
  if (HYBRID_GROUP_RE.test(group)) {
    return 'NICE';
  }
  if (CLASSICAL_GROUP_RE.test(group)) {
    return 'NAUGHTY';
  }
  return 'UNRATED';
}

export function sanitizeField(value, maxLen = 96) {
  if (typeof value !== 'string') return null;
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (!cleaned) return null;
  return cleaned.slice(0, maxLen);
}

export function xmlEscape(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function pickRoast(verdict, host, ledgerSequence) {
  const list = ROASTS[verdict] || ROASTS.UNRATED;
  if (list.length === 1) return list[0];
  let seed = Number.isInteger(ledgerSequence) ? Math.abs(ledgerSequence) : Date.now();
  for (let i = 0; i < host.length; i += 1) {
    seed = (seed * 31 + host.charCodeAt(i)) >>> 0;
  }
  return list[seed % list.length];
}

function extractStellarWeather(liveVault) {
  if (!liveVault || typeof liveVault !== 'object' || liveVault.ok !== true) {
    return null;
  }
  const seq = liveVault.ledgerSequence;
  if (!Number.isInteger(seq) || seq < 0) {
    return null;
  }
  return {
    ok: true,
    network: sanitizeField(liveVault.network, 48) || 'stellar:testnet',
    protocolVersion: Number.isInteger(liveVault.protocolVersion) ? liveVault.protocolVersion : null,
    ledgerSequence: seq,
    patternSeed: seq % 8,
    syncedAt: sanitizeField(liveVault.syncedAt, 48),
  };
}

function computeCspHeader(html) {
  const scriptMatches = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
  const hashes = scriptMatches.map((m) => {
    const hash = crypto.createHash('sha256').update(m[1], 'utf8').digest('base64');
    return `'sha256-${hash}'`;
  });
  const scriptSrc = hashes.length ? hashes.join(' ') : "'none'";
  return [
    "default-src 'none'",
    `script-src ${scriptSrc}`,
    "style-src 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "font-src 'none'",
    "media-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function atomicWriteFile(filePath, content) {
  ensureDir(path.dirname(filePath));
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, content, 'utf8');
  fs.renameSync(tmp, filePath);
}

async function readBodyCapped(resp, maxBytes = MAX_UPSTREAM_BYTES) {
  if (!resp.body) return { text: '', truncated: false };
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) chunks.push(Buffer.from(value.subarray(0, remaining)));
        total = maxBytes;
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(Buffer.from(value));
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock?.();
  }
  return { text: Buffer.concat(chunks, total).toString('utf8'), truncated };
}

function readRequestJsonObject(req, maxBytes = MAX_REQUEST_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let total = 0;
    let settled = false;
    const chunks = [];
    const fail = (code) => {
      if (settled) return;
      settled = true;
      reject(new Error(code));
    };
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        fail('payload_too_large');
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      if (chunks.length === 0) {
        settled = true;
        resolve({});
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        return fail('invalid_json');
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return fail('invalid_json_object');
      }
      settled = true;
      resolve(parsed);
    });
    req.on('error', () => fail('request_read_error'));
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.headersSent) return;
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function getClientIp(req) {
  // Prefer verified ingress header only; never blindly trust arbitrary X-Forwarded-For chains.
  const flyIp = req.headers['fly-client-ip'];
  if (typeof flyIp === 'string' && flyIp.trim()) {
    return flyIp.trim().slice(0, 64);
  }
  return req.socket?.remoteAddress || 'unknown';
}

export function createApp(options = {}) {
  const dataDir = options.dataDir || process.env.DATA_DIR || '/home/sprite/data';
  const drawerFile = path.join(dataDir, 'drawer.jsonl');
  const indexHtmlPath = options.indexHtmlPath || path.join(__dirname, 'index.html');
  const gatewayBaseUrl = (options.gatewayBaseUrl || process.env.CONNECTOR_GATEWAY_URL || DEFAULT_GATEWAY_BASE_URL).replace(/\/$/, '');
  const fetchFn = options.fetchFn || fetch;
  const rateLimitKnit = Number.isInteger(options.rateLimitKnit) ? options.rateLimitKnit : RATE_LIMIT_KNIT_PER_MIN;
  const rateLimitRead = Number.isInteger(options.rateLimitRead) ? options.rateLimitRead : RATE_LIMIT_READ_PER_MIN;
  const maxInFlight = Number.isInteger(options.maxInFlight) ? options.maxInFlight : MAX_IN_FLIGHT;
  const upstreamTimeoutMs = Number.isInteger(options.upstreamTimeoutMs) ? options.upstreamTimeoutMs : UPSTREAM_TIMEOUT_MS;
  const nowFn = options.nowFn || (() => new Date());
  const useConnectorDiscover = options.useConnectorDiscover ?? (!options.gatewayBaseUrl && !process.env.CONNECTOR_GATEWAY_URL);

  const indexHtml = fs.readFileSync(indexHtmlPath, 'utf8');
  const indexCsp = computeCspHeader(indexHtml);

  let discoveredGatewayUrl = gatewayBaseUrl;
  let gatewayCacheExpiresAt = 0;

  async function resolveGatewayBaseUrl() {
    if (!useConnectorDiscover) return discoveredGatewayUrl;
    const nowMs = Date.now();
    if (nowMs < gatewayCacheExpiresAt) return discoveredGatewayUrl;
    try {
      const { stdout } = await execFileAsync('sprite-env', ['connectors', 'find', CONNECTOR_NAME], {
        timeout: 4000,
        maxBuffer: 128 * 1024,
      });
      const parsed = JSON.parse(stdout);
      const foundUrl = parsed?.match === 'connected' ? parsed?.connector?.gateway_base_url : null;
      if (typeof foundUrl === 'string' && foundUrl.startsWith('http://sprite.internal/')) {
        discoveredGatewayUrl = foundUrl.replace(/\/$/, '');
      }
      gatewayCacheExpiresAt = Date.now() + 60_000;
    } catch {
      gatewayCacheExpiresAt = Date.now() + 15_000;
    }
    return discoveredGatewayUrl;
  }

  // Bounded FIFO drawer persisted atomically on NVMe (zero IPs stored)
  let drawer = [];
  let writeChain = Promise.resolve();

  function loadDrawer() {
    ensureDir(dataDir);
    if (!fs.existsSync(drawerFile)) {
      drawer = [];
      return;
    }
    try {
      const lines = fs.readFileSync(drawerFile, 'utf8').split('\n').filter(Boolean);
      const loaded = [];
      for (const line of lines.slice(-DRAWER_CAPACITY)) {
        try {
          const rec = JSON.parse(line);
          if (
            rec &&
            typeof rec === 'object' &&
            ALLOWLISTED_HOSTS.includes(rec.host) &&
            (rec.verdict === 'NICE' || rec.verdict === 'NAUGHTY')
          ) {
            loaded.push({
              id: sanitizeField(rec.id, 40) || crypto.randomBytes(6).toString('hex'),
              host: rec.host,
              verdict: rec.verdict,
              selectedGroup: sanitizeField(rec.selectedGroup, 64),
              protocol: sanitizeField(rec.protocol, 32),
              cipher: sanitizeField(rec.cipher, 64),
              probedAt: sanitizeField(rec.probedAt, 48),
              retrievedAt: sanitizeField(rec.retrievedAt, 48) || nowFn().toISOString(),
              ledgerSequence: Number.isInteger(rec.ledgerSequence) ? rec.ledgerSequence : null,
              patternSeed: Number.isInteger(rec.patternSeed) ? ((rec.patternSeed % 8) + 8) % 8 : 0,
              roast: sanitizeField(rec.roast, 200) || ROASTS[rec.verdict][0],
            });
          }
        } catch {
          // skip corrupt line
        }
      }
      drawer = loaded.slice(-DRAWER_CAPACITY);
      if (lines.length > DRAWER_CAPACITY) {
        persistDrawerSync();
      }
    } catch {
      drawer = [];
    }
  }

  function persistDrawerSync() {
    const payload = drawer.map((r) => JSON.stringify(r)).join('\n') + (drawer.length ? '\n' : '');
    atomicWriteFile(drawerFile, payload);
  }

  function recordSweater(record) {
    if (record.verdict !== 'NICE' && record.verdict !== 'NAUGHTY') {
      return Promise.resolve({ recorded: false, donatedOldest: false, drawerCount: drawer.length });
    }
    const clean = {
      id: crypto.randomBytes(6).toString('hex'),
      host: record.host,
      verdict: record.verdict,
      selectedGroup: record.selectedGroup,
      protocol: record.protocol,
      cipher: record.cipher,
      probedAt: record.probedAt,
      retrievedAt: record.retrievedAt,
      ledgerSequence: record.stellarWeather?.ledgerSequence ?? null,
      patternSeed: record.stellarWeather?.patternSeed ?? 0,
      roast: record.roast,
    };
    writeChain = writeChain.then(() => {
      let donatedOldest = false;
      drawer.push(clean);
      if (drawer.length > DRAWER_CAPACITY) {
        drawer = drawer.slice(-DRAWER_CAPACITY);
        donatedOldest = true;
      }
      try {
        persistDrawerSync();
      } catch {
        // Keep in-memory state consistent; never crash request handler
      }
      return { recorded: true, donatedOldest, drawerCount: drawer.length, id: clean.id };
    });
    return writeChain;
  }

  loadDrawer();

  // Bounded per-IP rate limiting
  const rateBuckets = new Map();
  let inFlight = 0;

  function pruneRateBuckets(nowMs) {
    if (rateBuckets.size < MAX_RATE_BUCKETS) return;
    for (const [k, v] of rateBuckets) {
      if (nowMs >= v.resetAt) rateBuckets.delete(k);
    }
    while (rateBuckets.size >= MAX_RATE_BUCKETS) {
      const oldest = rateBuckets.keys().next().value;
      if (oldest === undefined) break;
      rateBuckets.delete(oldest);
    }
  }

  function checkRateLimit(clientIp, scope, limit) {
    const nowMs = Date.now();
    const key = `${scope}:${clientIp}`;
    let bucket = rateBuckets.get(key);
    if (!bucket || nowMs >= bucket.resetAt) {
      pruneRateBuckets(nowMs);
      bucket = { count: 0, resetAt: nowMs + RATE_WINDOW_MS };
      rateBuckets.set(key, bucket);
    }
    bucket.count += 1;
    if (bucket.count > limit) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - nowMs) / 1000)),
      };
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }

  async function probeHost(host) {
    const base = await resolveGatewayBaseUrl();
    const url = `${base}/api/audit-brief?host=${encodeURIComponent(host)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), upstreamTimeoutMs);
    const started = Date.now();
    try {
      const resp = await fetchFn(url, {
        method: 'GET',
        headers: OUTBOUND_GATEWAY_HEADERS,
        redirect: 'manual',
        signal: controller.signal,
      });
      const latencyMs = Date.now() - started;
      if (resp.status >= 300 && resp.status < 400) {
        return {
          ok: false,
          failureCategory: 'upstream_redirect_blocked',
          httpStatus: resp.status,
          latencyMs,
          data: null,
        };
      }
      const { text, truncated } = await readBodyCapped(resp, MAX_UPSTREAM_BYTES);
      if (truncated) {
        return {
          ok: false,
          failureCategory: 'upstream_response_too_large',
          httpStatus: resp.status,
          latencyMs,
          data: null,
        };
      }
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        return {
          ok: false,
          failureCategory: 'malformed_upstream_json',
          httpStatus: resp.status,
          latencyMs,
          data: null,
        };
      }
      if (!resp.ok || !data || typeof data !== 'object') {
        return {
          ok: false,
          failureCategory: `upstream_http_${resp.status}`,
          httpStatus: resp.status,
          latencyMs,
          data: null,
        };
      }
      return {
        ok: true,
        failureCategory: null,
        httpStatus: resp.status,
        latencyMs,
        data,
      };
    } catch (err) {
      return {
        ok: false,
        failureCategory: err?.name === 'AbortError' ? 'upstream_timeout' : 'upstream_unreachable',
        httpStatus: 0,
        latencyMs: Date.now() - started,
        data: null,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://localhost');
    const pathname = reqUrl.pathname;
    const method = req.method || 'GET';
    const clientIp = getClientIp(req);

    // Health check (zero secrets, zero internal URLs/paths)
    if (method === 'GET' && pathname === '/api/health') {
      const rl = checkRateLimit(clientIp, 'read', rateLimitRead);
      if (!rl.allowed) {
        return sendJson(res, 429, { ok: false, error: 'rate_limited' }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      return sendJson(res, 200, {
        ok: true,
        service: SERVICE_NAME,
        version: VERSION,
        drawerCount: drawer.length,
        drawerCapacity: DRAWER_CAPACITY,
        drawerFull: drawer.length >= DRAWER_CAPACITY,
        allowlistedHosts: ALLOWLISTED_HOSTS,
        connectorName: CONNECTOR_NAME,
        outboundAuthHeaderSetByApp: Object.keys(OUTBOUND_GATEWAY_HEADERS).some((h) => /^authorization$/i.test(h)),
        checkedAt: nowFn().toISOString(),
      });
    }

    // Drawer gallery (bounded FIFO 97 completed verdicts, no IPs)
    if (method === 'GET' && pathname === '/api/drawer') {
      const rl = checkRateLimit(clientIp, 'read', rateLimitRead);
      if (!rl.allowed) {
        return sendJson(res, 429, { ok: false, error: 'rate_limited' }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      return sendJson(res, 200, {
        ok: true,
        drawerCount: drawer.length,
        drawerCapacity: DRAWER_CAPACITY,
        drawerFull: drawer.length >= DRAWER_CAPACITY,
        items: drawer.slice().reverse(),
        checkedAt: nowFn().toISOString(),
      });
    }

    // Main inspection endpoint
    if (method === 'POST' && pathname === '/api/knit') {
      const rl = checkRateLimit(clientIp, 'knit', rateLimitKnit);
      if (!rl.allowed) {
        return sendJson(
          res,
          429,
          {
            ok: false,
            error: 'rate_limited',
            message: 'Grandma needs a tea break! Too many sweaters per minute.',
            retryAfterSeconds: rl.retryAfterSeconds,
          },
          { 'Retry-After': String(rl.retryAfterSeconds) }
        );
      }
      if (inFlight >= maxInFlight) {
        return sendJson(res, 503, {
          ok: false,
          error: 'busy',
          message: 'All knitting needles are currently occupied. Try again in a moment.',
        });
      }

      let body;
      try {
        body = await readRequestJsonObject(req);
      } catch (err) {
        const code = err?.message || 'invalid_json';
        return sendJson(res, code === 'payload_too_large' ? 413 : 400, {
          ok: false,
          error: code,
          message: 'Send a small JSON object like { "host": "cloudflare.com" }.',
        });
      }

      const host = body.host;
      if (typeof host !== 'string' || !ALLOWLISTED_HOSTS.includes(host)) {
        return sendJson(res, 400, {
          ok: false,
          error: 'host_not_allowlisted',
          message: 'Choose one of the 5 approved domains.',
          allowlistedHosts: ALLOWLISTED_HOSTS,
        });
      }

      inFlight += 1;
      try {
        const probe = await probeHost(host);
        const retrievedAt = nowFn().toISOString();

        if (!probe.ok) {
          const result = {
            ok: false,
            host,
            verdict: 'UNRATED',
            roast: ROASTS.UNRATED[0],
            failureCategory: probe.failureCategory,
            selectedGroup: null,
            protocol: null,
            cipher: null,
            probedAt: null,
            retrievedAt,
            stellarWeather: null,
            outboundAuthHeaderSetByApp: false,
            drawerRecorded: false,
            drawerCount: drawer.length,
            drawerCapacity: DRAWER_CAPACITY,
            drawerFull: drawer.length >= DRAWER_CAPACITY,
            evidence: {
              connectorName: CONNECTOR_NAME,
              outboundAuthHeaderSetByApp: false,
              outboundHeadersSent: OUTBOUND_GATEWAY_HEADERS,
              upstreamHttpStatus: probe.httpStatus,
              latencyMs: probe.latencyMs,
              failureCategory: probe.failureCategory,
              livePqcOk: false,
              selectedGroup: null,
              protocol: null,
              cipher: null,
              probedAt: null,
              retrievedAt,
              stellarLedgerSequence: null,
              patternSeed: null,
              drawerRecorded: false,
            },
          };
          return sendJson(res, 200, result);
        }

        const livePqc = probe.data.livePqc;
        const liveVault = probe.data.liveVault;
        const verdict = classifyVerdict(livePqc);
        const stellarWeather = extractStellarWeather(liveVault);
        const selectedGroup = livePqc?.ok === true ? sanitizeField(livePqc.selectedGroup, 64) : null;
        const protocol = livePqc?.ok === true ? sanitizeField(livePqc.protocol, 32) : null;
        const cipher = livePqc?.ok === true ? sanitizeField(livePqc.cipher, 64) : null;
        const probedAt = livePqc?.ok === true ? sanitizeField(livePqc.probedAt, 48) : null;
        const failureCategory =
          verdict === 'UNRATED'
            ? livePqc?.ok !== true
              ? 'tls_probe_failed'
              : !selectedGroup
                ? 'missing_negotiated_group'
                : 'unrecognized_negotiated_group'
            : null;
        const roast = pickRoast(verdict, host, stellarWeather?.ledgerSequence ?? null);

        const persisted = await recordSweater({
          host,
          verdict,
          selectedGroup,
          protocol,
          cipher,
          probedAt,
          retrievedAt,
          stellarWeather,
          roast,
        });

        const payload = {
          ok: true,
          id: persisted.id || null,
          host,
          verdict,
          roast,
          failureCategory,
          selectedGroup,
          protocol,
          cipher,
          probedAt,
          retrievedAt,
          stellarWeather,
          outboundAuthHeaderSetByApp: false,
          drawerRecorded: persisted.recorded,
          donatedOldest: persisted.donatedOldest,
          drawerCount: persisted.drawerCount,
          drawerCapacity: DRAWER_CAPACITY,
          drawerFull: persisted.drawerCount >= DRAWER_CAPACITY,
          evidence: {
            connectorName: CONNECTOR_NAME,
            outboundAuthHeaderSetByApp: false,
            outboundHeadersSent: OUTBOUND_GATEWAY_HEADERS,
            upstreamHttpStatus: probe.httpStatus,
            latencyMs: probe.latencyMs,
            failureCategory,
            livePqcOk: livePqc?.ok === true,
            selectedGroup,
            protocol,
            cipher,
            probedAt,
            retrievedAt,
            stellarLedgerSequence: stellarWeather?.ledgerSequence ?? null,
            patternSeed: stellarWeather?.patternSeed ?? null,
            drawerRecorded: persisted.recorded,
          },
        };
        return sendJson(res, 200, payload);
      } finally {
        inFlight = Math.max(0, inFlight - 1);
      }
    }

    // Main page
    if ((method === 'GET' || method === 'HEAD') && pathname === '/') {
      const rl = checkRateLimit(clientIp, 'read', rateLimitRead);
      if (!rl.allowed) {
        return sendJson(res, 429, { ok: false, error: 'rate_limited' }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      const buf = Buffer.from(indexHtml, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Content-Security-Policy': indexCsp,
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
        'Cross-Origin-Resource-Policy': 'same-origin',
        'Content-Length': buf.byteLength,
      });
      if (method === 'HEAD') return res.end();
      return res.end(buf);
    }

    // Simple SVG favicon so browsers don't log 404
    if (method === 'GET' && pathname === '/favicon.svg') {
      const fav = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" fill="#008080"/><path d="M9 7h14l5 6-4 4-2-2v12H10V15l-2 2-4-4z" fill="#C40024" stroke="#FFEA00" stroke-width="2"/><text x="16" y="23" font-size="10" text-anchor="middle" fill="#00FF66">*</text></svg>';
      res.writeHead(200, {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'Cache-Control': 'public, max-age=86400',
        'X-Content-Type-Options': 'nosniff',
      });
      return res.end(fav);
    }

    return sendJson(res, 404, { ok: false, error: 'not_found' });
  });

  return { server, getDrawer: () => drawer.slice(), indexCsp };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const { server } = createApp();
  server.listen(port, '0.0.0.0', () => {
    console.log(`${SERVICE_NAME} v${VERSION} listening on :${port}`);
  });
}
