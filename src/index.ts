import { Hono } from 'hono'
import { cors } from 'hono/cors'
import { jwtVerify } from 'jose'
import { purgeExpiredChaosLogs } from './retention'
import {
  applyTypePoisoning,
  applyUnexpectedEof,
  resolveExecutedFault,
  stripReservedDiagnosticHeaders,
  type MutilationStrategyApplied
} from './mutilation'

type Bindings = {
  CHAOS_JWT_SECRET?: string
  DB: D1Database
  GATEWAY_SELF_HOSTS?: string
  SELF_DOMAINS?: string
  DATA_PLANE_URL?: string
  CONTROL_PLANE_URL?: string
}

/**
 * In-memory micro-cache for token revocation status and user jwtSalt.
 *
 * Architectural Invariant:
 * To maintain sub-millisecond edge proxy forwarding and avoid saturating Cloudflare D1
 * with synchronous database reads on every incoming packet, the gateway caches revocation
 * state for up to 5,000ms. This trade-off balances strict real-time revocation guarantees
 * with high-throughput edge performance. If D1 suffers transient lock contention, a
 * 60-second stale-while-revalidate fallback maintains proxy uptime.
 */
type RevocationCacheEntry = {
  jwtSalt: number
  isRevoked: number
  isDeleted: boolean
  cachedAt: number
}
const REVOCATION_CACHE_TTL_MS = 5000;
const revocationCache = new Map<string, RevocationCacheEntry>();

// In-memory throttle for Token.lastUsedAt updates (at most once every 60s per token) to prevent D1 write lock saturation
const LAST_USED_THROTTLE_MS = 60000;
const lastUsedThrottleCache = new Map<string, number>();

// In-memory sliding window rate limiter per Token (max 60 req/10s per token)
type RateLimitRecord = {
  timestamps: number[];
};
const RATE_LIMIT_WINDOW_MS = 10000;
const RATE_LIMIT_MAX_REQUESTS = 60;
const tokenRateLimitCache = new Map<string, RateLimitRecord>();

export function checkTokenRateLimit(tokenId: string): boolean {
  const now = Date.now();
  let record = tokenRateLimitCache.get(tokenId);
  if (!record) {
    record = { timestamps: [] };
    tokenRateLimitCache.set(tokenId, record);
  }
  record.timestamps = record.timestamps.filter(t => (now - t) < RATE_LIMIT_WINDOW_MS);
  if (record.timestamps.length >= RATE_LIMIT_MAX_REQUESTS) {
    return false;
  }
  record.timestamps.push(now);
  if (tokenRateLimitCache.size > 2000) {
    const oldestKey = tokenRateLimitCache.keys().next().value;
    if (oldestKey) tokenRateLimitCache.delete(oldestKey);
  }
  return true;
}

// In-memory throttle for ChaosLog writes (max 5 writes/s per token) to prevent D1 single-writer lock saturation
type TelemetryThrottleRecord = {
  count: number;
  windowStart: number;
};
const TELEMETRY_MAX_WRITES_PER_SEC = 5;
const telemetryThrottleCache = new Map<string, TelemetryThrottleRecord>();

// In-memory DoH DNS resolution cache (60s TTL) to prevent DNS rebinding SSRF
type DnsCacheEntry = {
  safe: boolean;
  cachedAt: number;
};
const DNS_CACHE_TTL_MS = 60000;
const dnsResolutionCache = new Map<string, DnsCacheEntry>();

export async function checkDomainDnsSafety(hostname: string): Promise<boolean> {
  const domain = hostname.toLowerCase().trim();
  if (/^[0-9.]+$/.test(domain) || domain.includes(':') || /^0x/i.test(domain)) {
    return !isPrivateIp(domain);
  }
  const now = Date.now();
  const cached = dnsResolutionCache.get(domain);
  if (cached && (now - cached.cachedAt) < DNS_CACHE_TTL_MS) {
    return cached.safe;
  }

  let safe = false;
  let hasNetworkError = false;
  try {
    const queryDns = async (qtype: 'A' | 'AAAA'): Promise<{ ips: string[]; error: boolean }> => {
      try {
        const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${qtype}`, {
          headers: { accept: 'application/dns-json' },
          signal: AbortSignal.timeout(3000)
        });
        if (!res.ok) return { ips: [], error: true };
        const data = await res.json() as any;
        if (data && data.Status === 0 && Array.isArray(data.Answer)) {
          const expectedType = qtype === 'A' ? 1 : 28;
          const ips = data.Answer
            .filter((a: any) => a.type === expectedType && typeof a.data === 'string')
            .map((a: any) => a.data);
          return { ips, error: false };
        }
        // Status 0 without answer (NODATA) or Status 3 (NXDOMAIN) are benign negative responses
        if (data && (data.Status === 0 || data.Status === 3)) {
          return { ips: [], error: false };
        }
        // Any other DNS status (Status 2 SERVFAIL, Status 5 REFUSED, etc.) is a resolution error
        return { ips: [], error: true };
      } catch {
        // Fall back to an empty record set on network errors or timeouts without polluting long-term negative cache
        return { ips: [], error: true };
      }
    };

    const [v4Res, v6Res] = await Promise.all([queryDns('A'), queryDns('AAAA')]);
    if (v4Res.error || v6Res.error) {
      hasNetworkError = true;
    }
    const allIps = [...v4Res.ips, ...v6Res.ips];
    // Strict Fail-Closed: Safe only when both queries succeeded without error,
    // at least one IP was resolved, and every resolved IP is confirmed public non-private.
    if (!v4Res.error && !v6Res.error && allIps.length > 0 && allIps.every(ip => !isPrivateIp(ip))) {
      safe = true;
    }
  } catch {
    safe = false;
    hasNetworkError = true;
  }

  // Only apply long-lived 60s cache if DNS resolution completed successfully without transient network faults.
  // Transient network errors fail-closed (return false) but are NOT cached for 60s to prevent temporary 3s blips
  // from locking out the target host for 1 minute.
  if (!hasNetworkError) {
    dnsResolutionCache.set(domain, { safe, cachedAt: now });
    if (dnsResolutionCache.size > 1000) {
      const firstKey = dnsResolutionCache.keys().next().value;
      if (firstKey) dnsResolutionCache.delete(firstKey);
    }
  }
  return safe;
}

export function _clearRevocationCache() {
  revocationCache.clear();
  lastUsedThrottleCache.clear();
  tokenRateLimitCache.clear();
  telemetryThrottleCache.clear();
  dnsResolutionCache.clear();
}

export function _getTelemetryThrottleCacheSize(): number {
  return telemetryThrottleCache.size;
}

export function _getDnsCacheEntry(domain: string) {
  return dnsResolutionCache.get(domain.toLowerCase().trim());
}

const app = new Hono<{ Bindings: Bindings }>()

// Zero-Trust CORS Support for Browser SPAs & Web UI Interceptor
app.use('*', cors({
  origin: (origin) => origin || '*',
  allowHeaders: ['Authorization', 'X-Chaos-Token', 'x-chaos-token', 'Content-Type', 'Accept', 'X-Requested-With'],
  allowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'],
  exposeHeaders: [
    'x-panic-t2',
    'x-panic-t3',
    'x-panic-colo',
    'x-panic-w1',
    'x-panic-w3',
    'X-Chaos-Reason',
    'X-Chaos-Client-Context',
    'X-Chaos-Mutilated',
    'X-Chaos-Mutation-Skipped',
    'X-Chaos-Executed-Fault'
  ],
  maxAge: 86400
}))

app.all('*', async (c) => {
  try {
    const authHeader = c.req.header('Authorization')
    const chaosHeader = c.req.header('X-Chaos-Token') || c.req.header('x-chaos-token')
    let token = chaosHeader || c.req.query('token')

    if (!token && authHeader && /^Bearer\s+/i.test(authHeader)) {
      token = authHeader.replace(/^Bearer\s+/i, '').trim()
    }

    if (!token) {
      return c.text('Panic Gateway: Missing Chaos Token', 401)
    }

    let payload: any;
    try {
      const jwtSecret = c.env.CHAOS_JWT_SECRET;
      if (!jwtSecret) {
        console.error('[SECURITY FATAL] Dedicated CHAOS_JWT_SECRET is missing. Rejecting request (Fail-Closed).');
        return c.text('Panic Gateway: CHAOS_JWT_SECRET not configured (Fail-Closed)', 500);
      }

      // Step 1: Pure in-memory decryption and signature verification (< 1ms)
      const secret = new TextEncoder().encode(jwtSecret)
      const result = await jwtVerify(token, secret, { algorithms: ['HS256'] })
      payload = result.payload;
    } catch (err) {
      // Fails instantly if signature mismatch or expired TTL
      return c.text('Panic Gateway: Invalid or Expired Chaos Token', 401)
    }

    // Step 2: Extract payload and verify against D1 for global revocation
    const targetHost = payload.targetHost as string
    const fault = payload.fault as string
    const scope = payload.scope as string || 'Global'
    const userId = payload.userId as string
    const tokenId = payload.tokenId as string
    const issuedWithSalt = (payload.issuedWithSalt ?? payload.jwtSalt) as number

    if (!targetHost || typeof targetHost !== 'string' || typeof userId !== 'string' || typeof tokenId !== 'string' || typeof issuedWithSalt !== 'number') {
      return c.text('Panic Gateway: Malformed Chaos Token', 400)
    }

    // In-memory sliding window rate limiter: prevent resource exhaustion & abuse
    if (!checkTokenRateLimit(tokenId)) {
      return c.json({
        error: {
          code: "rate_limit_exceeded",
          message: "Rate limit exceeded. Maximum 60 requests per 10 seconds per token.",
          policy: "token_sliding_window_limit",
          retry_after_seconds: 5
        }
      }, 429);
    }

    const incomingReqUrl = new URL(c.req.url);
    const blockedSelfHosts = collectGatewaySelfHosts(incomingReqUrl, c.env, c.req.header('host'));

    // Zero-Trust Second-Layer SSRF Defense: parse and validate target host against private networks and self domains
    const parsedTarget = parseTargetHost(targetHost);
    if (!parsedTarget || !isSafeTargetHost(targetHost, blockedSelfHosts)) {
      return c.text('Panic Gateway: Forbidden Target Host (SSRF Blocked)', 400)
    }

    // Real-time DNS resolution & rebinding defense: ensure resolved IPs are not private
    if (!(await checkDomainDnsSafety(parsedTarget.hostname))) {
      return c.text('Panic Gateway: Forbidden Target Host (SSRF Blocked)', 400);
    }

    if (!c.env.DB) {
      return c.text('Panic Gateway: Database binding required', 500)
    }

    // Check revocation, account deletion, and salt with micro-cache
    const cacheKey = `${userId}:${tokenId}`;
    const cached = revocationCache.get(cacheKey);
    const nowMs = Date.now();
    let row: { jwtSalt: number; githubId?: number | null; isRevoked: number | boolean; isDeleted?: boolean } | null = null;

    if (cached && (nowMs - cached.cachedAt) < REVOCATION_CACHE_TTL_MS) {
      row = { jwtSalt: cached.jwtSalt, isRevoked: cached.isRevoked, isDeleted: cached.isDeleted };
    } else {
      try {
        const stmt = c.env.DB.prepare(`
          SELECT u.jwtSalt, u.githubId, t.isRevoked 
          FROM User u 
          JOIN Token t ON u.id = t.userId 
          WHERE t.id = ? AND u.id = ?
        `).bind(tokenId, userId);
        row = await stmt.first<{ jwtSalt: number, githubId?: number | null, isRevoked: number | boolean }>();
        if (row) {
          const isDeleted = row.githubId === null;
          row.isDeleted = isDeleted;
          revocationCache.set(cacheKey, {
            jwtSalt: row.jwtSalt,
            isRevoked: typeof row.isRevoked === 'boolean' ? (row.isRevoked ? 1 : 0) : row.isRevoked,
            isDeleted,
            cachedAt: nowMs
          });
          if (revocationCache.size > 1000) {
            const firstKey = revocationCache.keys().next().value;
            if (firstKey) revocationCache.delete(firstKey);
          }
        }
      } catch (dbErr) {
        console.error('Panic Gateway DB Check Error:', dbErr);
        // Stale-while-revalidate fallback: tolerate transient D1 connection errors if cached within 60s
        if (cached && (nowMs - cached.cachedAt) < 60000) {
          row = { jwtSalt: cached.jwtSalt, isRevoked: cached.isRevoked, isDeleted: cached.isDeleted };
        } else {
          return c.text('Panic Gateway: Revocation check unavailable', 503);
        }
      }
    }

    if (!row || row.isDeleted || row.githubId === null) {
      return c.text('Panic Gateway: Token or User not found', 401)
    }
    if (Boolean(row.isRevoked) || row.jwtSalt !== issuedWithSalt) {
      return c.text('Panic Gateway: Token has been revoked', 401)
    }

    // Step 3: Traffic Scope Evaluation & Inject Faults
    let failOpenMode = false;
    let failOpenReason = '';
    let failOpenContext = '';

    const cf = c.req.raw.cf as any;
    const asOrg = (cf?.asOrganization || '').toLowerCase();
    const colo = (cf?.colo || 'UNKNOWN') as string;
    
    if (scope !== 'Global') {
      if (scope === 'Cloud ASNs') {
        if (!/amazon|google|microsoft|azure|digitalocean|cloudflare|fastly|akamai/i.test(asOrg)) {
          failOpenMode = true;
          failOpenReason = 'Not a recognized Cloud ASN';
        }
      } else if (scope === 'Cellular') {
        if (!/mobile|cellular|wireless|telecom|vodafone|verizon|t-mobile|at&t/i.test(asOrg)) {
          failOpenMode = true;
          failOpenReason = 'Not a recognized Cellular network';
        }
      } else if (scope === 'Cross-Region') {
        const isNorthAmericaEdge = [
          'LAX', 'SFO', 'SJC', 'SEA', 'IAD', 'EWR', 'ORD', 'DFW', 'ATL', 'MIA',
          'DEN', 'PHX', 'BOS', 'YYZ', 'YVR', 'IAH', 'MSP', 'DTW', 'CLT', 'PHL',
          'SLC', 'YUL', 'MEX'
        ].includes(colo);
        const isClientNA = cf?.continent === 'NA';
        if (!(isNorthAmericaEdge && !isClientNA)) {
          failOpenMode = true;
          failOpenReason = 'No cross-ocean routing detected (NA Edge anchor)';
        }
      } else if (scope === 'Bots Only') {
        const threatScore = cf?.threatScore;
        const ua = c.req.header('User-Agent') || '';
        const isHeadless = /HeadlessChrome|Puppeteer|Selenium|PhantomJS|curl|wget|python-requests/i.test(ua);
        const isThreat = threatScore !== undefined && threatScore > 20;
        if (!isHeadless && !isThreat) {
          failOpenMode = true;
          failOpenReason = 'Traffic appears human (No bot signatures)';
        }
      }
    }

    if (failOpenMode) {
      failOpenContext = `${asOrg || 'Unknown ASN'} (${colo})`;
    }

    let finalDelay = 0;
    // Helper to build headers early for aborts and responses
    // x-panic-w1 represents the Client Ingress Edge PoP coordinates (Cloudflare ingress DC)
    // x-panic-t2 is injected delay; x-panic-t3 represents estimated upstream backhaul latency
    const buildHeaders = (t2: number, t3: number) => {
      const rayHeader = c.req.header('cf-ray') || '';
      const rayColo = rayHeader.includes('-') ? rayHeader.split('-')[1]?.toUpperCase() : null;
      const colo = (c.req.raw.cf?.colo as string) || rayColo || 'EDGE';
      const w1 = getColoCoordinates(colo); // Already a string
      let w3Str = '0,0';
      if (payload.w3 && Array.isArray(payload.w3)) {
        w3Str = `${payload.w3[0]},${payload.w3[1]}`;
      } else if (payload.chaosPolicy?.w3 && Array.isArray(payload.chaosPolicy.w3)) {
        w3Str = `${payload.chaosPolicy.w3[0]},${payload.chaosPolicy.w3[1]}`;
      }
      return {
        'x-panic-w1': String(w1),
        'x-panic-w3': String(w3Str),
        'x-panic-t2': String(t2),
        'x-panic-t3': String(t3),
        'x-panic-colo': String(colo)
      };
    };

    const rayId = c.req.header('cf-ray') || 'unknown';
    const rayColo = rayId.includes('-') ? rayId.split('-')[1]?.toUpperCase() : null;
    const currentColo = (c.req.raw.cf?.colo as string) || rayColo || 'EDGE';
    const validatedUpstreamUrl = buildValidatedUpstreamUrl(parsedTarget, incomingReqUrl, blockedSelfHosts);
    if (!validatedUpstreamUrl) {
      return c.text('Panic Gateway: Forbidden Target Host (SSRF Blocked)', 400);
    }
    const fullTargetUrl = validatedUpstreamUrl.toString();

    if (!failOpenMode) {
      if (fault === '502') {
      const executedFault = resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, syntheticFault: '502', latencyAdded: 0 });
      logTelemetryAsync(c, payload, { targetUrl: fullTargetUrl, statusCode: 502, latencyAdded: 0, rayId, edgeColo: currentColo, executedFault, token });
      return new Response(JSON.stringify({
        error: {
          code: "bad_gateway",
          message: "Edge proxy was unable to establish a connection to the upstream origin.",
          reason: "ERR_CONNECTION_REFUSED (Chaos Intercept)"
        },
        trace: {
          ray_id: rayId,
          edge_colo: currentColo
        }
      }, null, 2), { 
        status: 502, 
        headers: Object.assign({ 'Content-Type': 'application/json', 'X-Chaos-Executed-Fault': executedFault }, buildHeaders(0, 0)) 
      });
    }
    if (fault === '504') {
      await new Promise(r => setTimeout(r, 2000));
      const executedFault = resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, syntheticFault: '504', latencyAdded: 2000 });
      logTelemetryAsync(c, payload, { targetUrl: fullTargetUrl, statusCode: 504, latencyAdded: 2000, rayId, edgeColo: currentColo, executedFault, token });
      return new Response(JSON.stringify({
        error: {
          code: "gateway_timeout",
          message: "Upstream origin failed to respond within the configured mock threshold (2000ms).",
          upstream_target: targetHost
        },
        trace: {
          ray_id: rayId,
          edge_colo: currentColo
        }
      }, null, 2), { 
        status: 504, 
        headers: Object.assign({ 'Content-Type': 'application/json', 'X-Chaos-Executed-Fault': executedFault }, buildHeaders(2000, 0)) 
      });
    }
    if (fault === '429') {
      const executedFault = resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, syntheticFault: '429', latencyAdded: 0 });
      logTelemetryAsync(c, payload, { targetUrl: fullTargetUrl, statusCode: 429, latencyAdded: 0, rayId, edgeColo: currentColo, executedFault, token });
      return new Response(JSON.stringify({
        error: {
          code: "rate_limit_exceeded",
          message: "Edge traffic throttling engaged. Token bucket depleted.",
          policy: "chaos_strict_throttle",
          retry_after_seconds: 5
        },
        trace: {
          ray_id: rayId,
          edge_colo: currentColo
        }
      }, null, 2), { 
        status: 429, 
        headers: Object.assign({ 'Content-Type': 'application/json', 'X-Chaos-Executed-Fault': executedFault }, buildHeaders(0, 0)) 
      });
    }
    if (fault === '444') {
      const executedFault = resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, syntheticFault: '444', latencyAdded: 0 });
      logTelemetryAsync(c, payload, { targetUrl: fullTargetUrl, statusCode: 444, latencyAdded: 0, rayId, edgeColo: currentColo, executedFault, token });
      return new Response('', {
        status: 444,
        statusText: 'No Response',
        headers: Object.assign({ 'X-Chaos-Executed-Fault': executedFault }, buildHeaders(0, 0))
      });
    }
    if (fault === 'latency') {
      const dropRate = Number(payload.packetLoss) || Number(payload.chaosPolicy?.packetLoss) || 0;
      let shouldDrop = false;
      if (dropRate > 0) {
        const arr = new Uint32Array(1);
        crypto.getRandomValues(arr);
        const rand = arr[0] / (0xffffffff + 1);
        shouldDrop = rand < (dropRate / 100);
      }
      
      if (shouldDrop) {
        const executedFault = resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, syntheticFault: 'DROP_444', latencyAdded: 0 });
        logTelemetryAsync(c, payload, { targetUrl: fullTargetUrl, statusCode: 444, latencyAdded: 0, rayId, edgeColo: currentColo, executedFault, token });
        return new Response('', {
          status: 444,
          statusText: 'No Response',
          headers: Object.assign({ 'X-Chaos-Executed-Fault': executedFault }, buildHeaders(0, 0))
        });
      }

      let baseLatency = Number(payload.latency) || Number(payload.chaosPolicy?.latency?.base) || 0
      let jitter = Number(payload.jitter) || Number(payload.chaosPolicy?.latency?.jitter) || 0
      let dist = (payload.distribution || payload.chaosPolicy?.latency?.distribution) as string

      finalDelay = baseLatency
      if (jitter > 0) {
        const getRand = () => {
          const arr = new Uint32Array(1);
          crypto.getRandomValues(arr);
          return arr[0] / (0xffffffff + 1);
        };

        if (dist === 'Uniform') {
          finalDelay = baseLatency + (getRand() * 2 - 1) * jitter
        } else if (dist === 'Normal') {
          // Box-Muller transform
          let u = 0, v = 0;
          while (u === 0) u = getRand(); 
          while (v === 0) v = getRand();
          let num = Math.sqrt(-2.0 * Math.log(u)) * Math.cos(2.0 * Math.PI * v);
          num = num / 10.0 + 0.5; // Translate to 0 -> 1
          if (num > 1 || num < 0) num = 0.5; // fallback to mean (0.5 => baseLatency) beyond ±5σ norm range
          finalDelay = baseLatency + ((num * 2 - 1) * jitter)
        } else if (dist === 'Spikes') {
          // 5% chance to hit maximum jitter
          if (getRand() < 0.05) {
            finalDelay = baseLatency + jitter
          } else {
            finalDelay = baseLatency
          }
        }
      }

      finalDelay = Math.max(0, Math.round(finalDelay));
      if (finalDelay > 30000) finalDelay = 30000;
      if (finalDelay > 0) {
        await new Promise((resolve) => setTimeout(resolve, finalDelay));
      }
    }
    }

    // Step 4: Proxy request using strictly validated upstream URL (fail-closed, never mutating incoming URL hostname)
    const url = validatedUpstreamUrl;
    const hostForHeader = parsedTarget.isIpv6 ? `[${parsedTarget.hostname}]` : parsedTarget.hostname;
    const hostHeaderVal = parsedTarget.port ? `${hostForHeader}:${parsedTarget.port}` : hostForHeader;

    const headers = new Headers(c.req.raw.headers)
    stripHopByHopHeaders(headers)
    headers.set('Host', hostHeaderVal)

    // Strip chaos headers to prevent leaking credentials to upstream service
    headers.delete('x-chaos-token')
    headers.delete('X-Chaos-Token')

    // Strip incoming chaos Authorization header if it matched our token (case-insensitive RFC 6750)
    const incomingAuth = headers.get('Authorization')
    if (incomingAuth && incomingAuth.replace(/^Bearer\s+/i, '').trim() === token) {
      headers.delete('Authorization')
    }
    if (['GET', 'HEAD'].includes(c.req.method)) {
      headers.delete('content-length')
    }

    const mutilation = payload.mutilationStrategy || 'None';
    if (!failOpenMode && fault === 'latency' && mutilation !== 'None') {
      // Force upstream to return uncompressed identity stream so text mutilation doesn't corrupt compressed binary gzip/br
      headers.set('accept-encoding', 'identity');
    }

    const newReq = new Request(url.toString(), {
      method: c.req.method,
      headers: headers,
      body: ['GET', 'HEAD'].includes(c.req.method) ? null : c.req.raw.body,
      redirect: 'manual'
    })

    // Isolate upstream fetch transport failures from Gateway-internal body processing
    // and Response construction so internal exceptions return 500 rather than UPSTREAM_ERROR.
    const startT3 = Date.now();
    let response: Response;
    try {
      response = await fetch(newReq);
    } catch (err: any) {
      console.error('Panic Gateway Proxy Origin Error:', err);
      const executedFault = resolveExecutedFault({
        failOpenMode,
        upstreamFailed: true,
        appliedMutilation: null,
        latencyAdded: finalDelay
      });
      try {
        logTelemetryAsync(c, payload, {
          targetUrl: url.toString(),
          latencyAdded: finalDelay,
          statusCode: 502,
          rayId,
          edgeColo: currentColo,
          isFailOpen: failOpenMode,
          executedFault,
          token
        });
      } catch (e: any) {
        console.error('Telemetry synchronous error:', e);
      }
      const errHeaders: Record<string, string> = Object.assign(
        { 'Content-Type': 'application/json', 'X-Chaos-Executed-Fault': executedFault },
        buildHeaders(finalDelay, 0)
      );
      if (failOpenMode) {
        errHeaders['X-Chaos-Reason'] = `Policy Scope Mismatch (${failOpenReason})`;
        errHeaders['X-Chaos-Client-Context'] = failOpenContext;
      }
      return new Response(JSON.stringify({
        error: {
          code: "bad_gateway",
          message: "Edge proxy was unable to establish a connection to the upstream origin.",
          target: targetHost
        },
        trace: {
          ray_id: rayId,
          edge_colo: currentColo
        }
      }, null, 2), { 
        status: 502,
        headers: errHeaders
      });
    }
    const t3 = Date.now() - startT3;

    let resBody: any = response.body;
    const newHeaders = new Headers(response.headers);
    stripHopByHopHeaders(newHeaders);
    // Unconditionally strip upstream-provided reserved diagnostic headers before setting
    // authoritative Gateway telemetry and execution outcome headers.
    stripReservedDiagnosticHeaders(newHeaders);

    // CORS credential reflection defense: unconditionally strip upstream credentials header
    newHeaders.delete('access-control-allow-credentials');

    // Defensive security headers for all proxied responses
    newHeaders.set('X-Content-Type-Options', 'nosniff');
    newHeaders.set('Content-Security-Policy', "sandbox; default-src 'none';");

    // Null-body responses (101, 204, 205, 304, or HEAD) cannot have a body per Fetch standard
    const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);
    const isNullBody = NULL_BODY_STATUSES.has(response.status) || c.req.method === 'HEAD';
    const MAX_MUTILATION_BYTES = 2 * 1024 * 1024; // 2MB Worker memory safety cap
    let appliedMutilation: MutilationStrategyApplied | null = null;

    if (isNullBody) {
      resBody = null;
      if (!failOpenMode && fault === 'latency' && mutilation !== 'None') {
        newHeaders.set('X-Chaos-Mutation-Skipped', 'Null-body response cannot be mutated');
      }
    } else if (!failOpenMode && fault === 'latency' && mutilation !== 'None') {
      if (mutilation === 'Empty Shell') {
        await response.body?.cancel().catch(() => {});
        newHeaders.delete('content-length');
        newHeaders.delete('content-encoding');
        newHeaders.set('content-type', 'application/json');
        newHeaders.set('X-Chaos-Mutilated', 'Empty Shell');
        appliedMutilation = 'Empty Shell';
        resBody = JSON.stringify({
          data: null,
          items: [],
          metadata: { total: 0, page: 1 },
          _chaos_intercept: "Memory corruption simulated. Payload nullified."
        }, null, 2);
      } else {
        const contentEncoding = (response.headers.get('content-encoding') || '').toLowerCase();
        const isCompressed = contentEncoding && contentEncoding !== 'identity';

        if (isCompressed) {
          // Compressed upstream payloads cannot be safely UTF-8 decoded without corruption.
          newHeaders.set('X-Chaos-Mutation-Skipped', 'Upstream compressed encoding not decodable');
          resBody = response.body;
        } else {
          const contentLen = Number(response.headers.get('content-length'));
          if (!isNaN(contentLen) && contentLen > MAX_MUTILATION_BYTES) {
            newHeaders.set('X-Chaos-Mutation-Skipped', 'Payload exceeds 2MB limit');
          } else {
            const readRes = await readBodyUpToLimit(response, MAX_MUTILATION_BYTES);
            if (readRes.exceeded) {
              resBody = readRes.stream;
              newHeaders.set('X-Chaos-Mutation-Skipped', 'Payload exceeds 2MB limit');
            } else {
              const rawText = readRes.text || '';
              newHeaders.delete('content-length');
              newHeaders.delete('content-encoding');

              if (mutilation === 'Unexpected EOF') {
                const eofRes = applyUnexpectedEof(rawText);
                if (eofRes.mutated) {
                  newHeaders.set('X-Chaos-Mutilated', 'Unexpected EOF');
                  appliedMutilation = 'Unexpected EOF';
                  resBody = eofRes.body;
                } else {
                  newHeaders.set('X-Chaos-Mutation-Skipped', eofRes.skipReason || 'Unexpected EOF skipped');
                  resBody = rawText;
                }
              } else if (mutilation === 'Type Poisoning') {
                const poisonRes = applyTypePoisoning(rawText);
                if (poisonRes.mutated) {
                  newHeaders.set('X-Chaos-Mutilated', 'Type Poisoning');
                  appliedMutilation = 'Type Poisoning';
                  resBody = poisonRes.body;
                } else {
                  newHeaders.set('X-Chaos-Mutation-Skipped', poisonRes.skipReason || 'Type poisoning skipped');
                  resBody = rawText;
                }
              } else {
                resBody = rawText;
              }
            }
          }
        }
      }
    }

    const newRes = new Response(resBody, {
      status: response.status,
      statusText: response.statusText,
      headers: newHeaders
    });

    const executedFault = resolveExecutedFault({
      failOpenMode,
      upstreamFailed: false,
      appliedMutilation,
      latencyAdded: finalDelay
    });

    // Start telemetry async with authentic upstream response status only AFTER successful new Response instantiation
    try {
      logTelemetryAsync(c, payload, {
        targetUrl: url.toString(),
        latencyAdded: finalDelay,
        statusCode: response.status,
        rayId,
        edgeColo: currentColo,
        isFailOpen: failOpenMode,
        executedFault,
        token
      });
    } catch (e: any) {
      console.error('Telemetry synchronous error:', e);
    }

    newRes.headers.set('X-Chaos-Executed-Fault', executedFault);
    if (failOpenMode) {
      newRes.headers.set('X-Chaos-Reason', `Policy Scope Mismatch (${failOpenReason})`);
      newRes.headers.set('X-Chaos-Client-Context', failOpenContext);
    }

    const panicHeaders = buildHeaders(finalDelay, t3);
    Object.entries(panicHeaders).forEach(([k, v]) => newRes.headers.set(k, v));

    return newRes;
  } catch (globalErr: any) {
    console.error('Panic Gateway Global Exception:', globalErr);
    return c.text('Panic Gateway: Internal Proxy Error', 500);
  }
})

export function sanitizeTargetUrl(rawUrl: string): string {
  if (!rawUrl) return '';
  try {
    const parsed = new URL(rawUrl);
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (/(token|key|secret|pass|auth|cred|sign|bearer)/i.test(key)) {
        parsed.searchParams.set(key, '[REDACTED]');
      }
    }
    return parsed.toString();
  } catch {
    return rawUrl.replace(/([?&](?:[^=&#\s]*(?:token|key|secret|pass|auth|cred|sign|bearer)[^=&#\s]*)=)[^&#\s]*/gi, '$1[REDACTED]');
  }
}

interface TelemetryOptions {
  latencyAdded?: number;
  targetUrl?: string;
  statusCode?: number;
  rayId?: string;
  edgeColo?: string;
  isFailOpen?: boolean;
  executedFault?: string;
  token?: string;
}

// Asynchronous Logging with backward-compatible schema fallback
function logTelemetryAsync(c: any, payload: any, options: TelemetryOptions = {}) {
  try {
    if (!c.env?.DB) return;
    const userId = payload.userId;
    const tokenId = payload.tokenId;
    const fault = options.executedFault ?? (options.isFailOpen ? 'PASSTHROUGH' : payload.fault);
    const source = payload.source || 'DIRECT_DATA_PLANE';
    
    // Prefer the authenticated token already verified by the request handler so tokenHint
    // strictly matches the active credential extraction precedence.
    let tokenHint: string | null = null;
    const fallbackAuth = c.req.header('Authorization');
    const rawToken =
      options.token ||
      c.req.header('X-Chaos-Token') ||
      c.req.header('x-chaos-token') ||
      c.req.query('token') ||
      (fallbackAuth && /^Bearer\s+/i.test(fallbackAuth) ? fallbackAuth.replace(/^Bearer\s+/i, '').trim() : '') ||
      '';
    if (rawToken && rawToken.startsWith('eyJ')) {
      tokenHint = `eyJhbGci...${rawToken.slice(-4)}`;
    } else if (typeof payload.tokenHint === 'string' && payload.tokenHint.startsWith('eyJ')) {
      tokenHint = payload.tokenHint;
    } else if (tokenId) {
      tokenHint = `eyJhbGci...${String(tokenId).slice(-4)}`;
    }
    
    const latencyAdded = options.latencyAdded ?? 0;
    let rawTarget = options.targetUrl || (payload.targetHost ? `https://${payload.targetHost}` : '');
    if (!rawTarget || rawTarget === 'target' || rawTarget === 'https://target') {
      rawTarget = payload.targetHost ? `https://${payload.targetHost}` : 'https://jsonplaceholder.typicode.com';
    }
    const targetUrl = sanitizeTargetUrl(rawTarget);
    const statusCode = options.statusCode ?? (fault === '502' ? 502 : fault === '504' ? 504 : fault === '429' ? 429 : 200);
    const rayId = options.rayId || c.req.header('cf-ray') || 'unknown';
    const rayColo = rayId.includes('-') ? rayId.split('-')[1]?.toUpperCase() : null;
    const edgeColo = options.edgeColo || (c.req.raw.cf?.colo as string) || rayColo || 'EDGE';

    const now = new Date();
    const isoTime = now.toISOString();
    const nowTime = now.getTime();

    // In-memory throttle: only write UPDATE Token SET lastUsedAt to D1 if > 60s has elapsed for this token
    const lastUpdate = lastUsedThrottleCache.get(tokenId) || 0;
    const shouldUpdateLastUsed = (nowTime - lastUpdate) > LAST_USED_THROTTLE_MS;

    // In-memory throttle: max 5 writes/s per token for ChaosLog to prevent D1 single-writer queue saturation
    let shouldInsertLog = true;
    if (tokenId) {
      let rec = telemetryThrottleCache.get(tokenId);
      if (!rec || (nowTime - rec.windowStart) >= 1000) {
        rec = { count: 1, windowStart: nowTime };
        telemetryThrottleCache.set(tokenId, rec);
        if (telemetryThrottleCache.size > 2000) {
          const oldestKey = telemetryThrottleCache.keys().next().value;
          if (oldestKey) telemetryThrottleCache.delete(oldestKey);
        }
      } else {
        if (rec.count >= TELEMETRY_MAX_WRITES_PER_SEC) {
          shouldInsertLog = false;
        } else {
          rec.count++;
        }
      }
    }

    const updatePromises: Promise<any>[] = [];

    if (shouldInsertLog && typeof c.env.DB.prepare === 'function') {
      // Insert Chaos Log with structured fields (falls back to legacy 5-param insert if table not yet migrated)
      updatePromises.push(
        c.env.DB.prepare(`
          INSERT INTO ChaosLog (
            id, userId, targetUrl, injectedFault, executedAt,
            source, tokenId, tokenHint, edgeColo, statusCode, latencyMs, rayId
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          crypto.randomUUID(), userId, targetUrl, fault, isoTime,
          source, tokenId, tokenHint, edgeColo, statusCode, latencyAdded, rayId
        ).run().catch((insertErr: any) => {
          const errMsg = String(insertErr?.message || insertErr || '');
          if (/no such column|has no column named/i.test(errMsg)) {
            return c.env.DB.prepare('INSERT INTO ChaosLog (id, userId, targetUrl, injectedFault, executedAt) VALUES (?, ?, ?, ?, ?)')
              .bind(crypto.randomUUID(), userId, targetUrl, fault, isoTime)
              .run();
          }
          console.error('Panic Gateway ChaosLog insert failed:', insertErr);
        })
      );
    }

    if (shouldUpdateLastUsed && typeof c.env.DB.prepare === 'function') {
      lastUsedThrottleCache.set(tokenId, nowTime);
      if (lastUsedThrottleCache.size > 1000) {
        const oldestKey = lastUsedThrottleCache.keys().next().value;
        if (oldestKey) lastUsedThrottleCache.delete(oldestKey);
      }
      updatePromises.push(
        c.env.DB.prepare('UPDATE Token SET lastUsedAt = ? WHERE id = ?')
          .bind(isoTime, tokenId)
          .run()
      );
    }

    if (updatePromises.length === 0) return;

    const telemetryPromise = Promise.all(updatePromises).catch((err: any) => console.error('Panic Gateway Telemetry Error:', err));

    try {
      if (c.executionCtx?.waitUntil) {
        c.executionCtx.waitUntil(telemetryPromise);
      }
    } catch {
      // Vitest/mock runner without Worker ExecutionContext
    }
  } catch (err: any) {
    console.error('Panic Gateway Telemetry Synchronous Error:', err);
  }
}

function getColoCoordinates(colo: string): string {
  // A mapping of major Cloudflare Colos to their approximate Coordinates
  const coloMap: Record<string, [number, number]> = {
    'SFO': [-122.3933, 37.7697], // San Francisco
    'SJC': [-121.8863, 37.3382], // San Jose
    'LAX': [-118.2437, 34.0522], // Los Angeles
    'FRA': [8.6821, 50.1109],    // Frankfurt
    'HKG': [114.1095, 22.3964],  // Hong Kong
    'NRT': [139.6917, 35.6895],  // Tokyo
    'LHR': [-0.1278, 51.5074],   // London
    'CDG': [2.3522, 48.8566],    // Paris
    'SIN': [103.8198, 1.3521],   // Singapore
    'SYD': [151.2093, -33.8688], // Sydney
    'IAD': [-77.0369, 38.9072],  // Washington DC
    'EWR': [-74.1745, 40.6895],  // Newark / NYC
    'AMS': [4.9041, 52.3676],    // Amsterdam
    'BOM': [72.8777, 19.0760],   // Mumbai
    'GRU': [-46.6333, -23.5505], // Sao Paulo
    'DFW': [-97.0403, 32.8998],  // Dallas
    'ATL': [-84.4277, 33.6407],  // Atlanta
    'MIA': [-80.2870, 25.7959],  // Miami
    'ORD': [-87.9073, 41.9742],  // Chicago
    'SEA': [-122.3088, 47.4502], // Seattle
    'DEN': [-104.6737, 39.8561], // Denver
    'IAH': [-95.3368, 29.9902],  // Houston
    'BOS': [-71.0096, 42.3656],  // Boston
    'PHX': [-112.0078, 33.4373], // Phoenix
    'YYZ': [-79.6248, 43.6777],  // Toronto
    'YVR': [-123.1844, 49.1967], // Vancouver
    'ICN': [126.9780, 37.5665],  // Seoul
    'TPE': [121.5654, 25.0330],  // Taipei
    'KIX': [135.5023, 34.6937],  // Osaka
    'BKK': [100.5018, 13.7563],  // Bangkok
    'KUL': [101.6869, 3.1390],   // Kuala Lumpur
    'CGK': [106.8456, -6.2088],  // Jakarta
    'MNL': [120.9842, 14.5995],  // Manila
    'DEL': [77.2090, 28.6139],   // New Delhi
    'MAA': [80.2707, 13.0827],   // Chennai
    'BLR': [77.5946, 12.9716],   // Bengaluru
    'MEL': [144.9631, -37.8136], // Melbourne
    'BNE': [153.0251, -27.4698], // Brisbane
    'PER': [115.8605, -31.9505], // Perth
    'AKL': [174.7633, -36.8485], // Auckland
    'MAD': [-3.7038, 40.4168],   // Madrid
    'BCN': [2.1734, 41.3851],    // Barcelona
    'MXP': [9.1900, 45.4642],    // Milan
    'ZRH': [8.5417, 47.3769],    // Zurich
    'VIE': [16.3738, 48.2082],   // Vienna
    'MUC': [11.5820, 48.1351],   // Munich
    'WAW': [21.0122, 52.2297],   // Warsaw
    'ARN': [18.0686, 59.3293],   // Stockholm
    'CPH': [12.5683, 55.6761],   // Copenhagen
    'DUB': [-6.2603, 53.3498],   // Dublin
    'MAN': [-2.2426, 53.4808],   // Manchester
    'HEL': [24.9384, 60.1699],   // Helsinki
    'DXB': [55.2708, 25.2048],   // Dubai
    'JNB': [28.0473, -26.2041],  // Johannesburg
    'MEX': [-99.1332, 19.4326],  // Mexico City
    'BOG': [-74.0721, 4.7110],   // Bogota
    'SCL': [-70.6693, -33.4489], // Santiago
    'EZE': [-58.3816, -34.6037], // Buenos Aires
    'MSP': [-93.2650, 44.9778],  // Minneapolis
    'LAS': [-115.1398, 36.1699], // Las Vegas
    'SLC': [-111.8910, 40.7608]  // Salt Lake City
  };
  
  if (coloMap[colo]) {
    return `${coloMap[colo][0]},${coloMap[colo][1]}`;
  }
  // Explicit sentinel when ingress colo is unmapped (avoids Null Island 0,0 ambiguity)
  return 'unknown';
}

function stripHopByHopHeaders(headers: Headers): void {
  // Strip upstream Set-Cookie / Set-Cookie2 headers to prevent parent-domain cookie tossing
  headers.delete('set-cookie');
  headers.delete('set-cookie2');

  const connectionVal = headers.get('connection');
  if (connectionVal) {
    for (const name of connectionVal.split(',')) {
      const trimmed = name.trim();
      if (trimmed) headers.delete(trimmed);
    }
  }
  const hopByHop = [
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailers',
    'transfer-encoding',
    'upgrade'
  ];
  for (const h of hopByHop) {
    headers.delete(h);
  }
}

async function readBodyUpToLimit(
  res: Response,
  maxBytes: number
): Promise<{ exceeded: boolean; text?: string; stream?: ReadableStream<Uint8Array> }> {
  if (!res.body) return { exceeded: false, text: '' };
  const reader = res.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      total += value.byteLength;
      if (total > maxBytes) {
        const passthrough = new ReadableStream<Uint8Array>({
          start(controller) {
            for (const ch of chunks) controller.enqueue(ch);
          },
          async pull(controller) {
            const { done: d, value: v } = await reader.read();
            if (d) controller.close();
            else if (v) controller.enqueue(v);
          },
          cancel(reason) {
            return reader.cancel(reason);
          }
        });
        return { exceeded: true, stream: passthrough };
      }
    }
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const ch of chunks) {
    combined.set(ch, offset);
    offset += ch.byteLength;
  }
  return { exceeded: false, text: new TextDecoder().decode(combined) };
}

function isPrivateIpv4Octets(b0: number, b1: number, b2: number, b3: number): boolean {
  if (b0 === 0) return true; // 0.0.0.0/8
  if (b0 === 10) return true; // 10.0.0.0/8
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return true; // 100.64.0.0/10 carrier NAT
  if (b0 === 127) return true; // 127.0.0.0/8 loopback
  if (b0 === 169 && b1 === 254) return true; // 169.254.0.0/16 cloud metadata
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true; // 172.16.0.0/12
  if (b0 === 192 && b1 === 0 && b2 === 0) return true; // 192.0.0.0/24
  if (b0 === 192 && b1 === 0 && b2 === 2) return true; // 192.0.2.0/24
  if (b0 === 192 && b1 === 168) return true; // 192.168.0.0/16
  if (b0 === 198 && (b1 === 18 || b1 === 19)) return true; // 198.18.0.0/15
  if (b0 === 198 && b1 === 51 && b2 === 100) return true; // 198.51.100.0/24
  if (b0 === 203 && b1 === 0 && b2 === 113) return true; // 203.0.113.0/24
  if (b0 >= 224) return true; // multicast & reserved (incl. 255.255.255.255)
  void b3;
  return false;
}

export interface ParsedHost {
  hostname: string;
  port: string;
  isIpv6: boolean;
  isIp: boolean;
}

/**
 * Parses a strictly canonical dotted-decimal IPv4 address (four octets 0..255, no leading zeros).
 * Rejects octal, hexadecimal, integer, or malformed representations.
 */
export function parseCanonicalIpv4(ip: string): [number, number, number, number] | null {
  if (!ip || typeof ip !== 'string') return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;

  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const val = Number(part);
    if (val > 255) return null;
    octets.push(val);
  }
  return [octets[0], octets[1], octets[2], octets[3]];
}

function isValidIpv6(ip: string): boolean {
  return parseIpv6Words(ip) !== null;
}

/**
 * Parses a raw target host string into canonical hostname, validated optional port, and network type.
 * Mirrors the Control Plane parser exactly.
 */
export function parseTargetHost(rawHost: string): ParsedHost | null {
  if (!rawHost || typeof rawHost !== 'string') return null;
  const host = rawHost.trim().toLowerCase();
  if (host.length === 0 || /[/?#@\\\s]/.test(host)) return null;

  // 1. Bracketed IPv6: [2606::1]:8080, [2606::1], or [::ffff:1.1.1.1]
  if (host.startsWith('[')) {
    const match = host.match(/^\[([0-9a-f:.]+)\](?::([1-9]\d{0,4}))?$/);
    if (!match) return null;
    const ip = match[1];
    const port = match[2] || '';
    if (port) {
      const portNum = Number(port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
    }
    if (!isValidIpv6(ip)) return null;
    return { hostname: ip, port, isIpv6: true, isIp: true };
  }

  if (host.includes('[') || host.includes(']')) return null;

  // 2. Host with port (single colon) or bare IPv6 (two or more colons)
  if (host.includes(':')) {
    const parts = host.split(':');
    if (parts.length === 2) {
      const [hostname, port] = parts;
      if (!hostname || !/^[1-9]\d{0,4}$/.test(port)) return null;
      const portNum = Number(port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
      return { hostname, port, isIpv6: false, isIp: parseCanonicalIpv4(hostname) !== null };
    }
    // 3. Bare IPv6
    if (!isValidIpv6(host)) return null;
    return { hostname: host, port: '', isIpv6: true, isIp: true };
  }

  // 4. Standard domain or canonical IPv4
  return { hostname: host, port: '', isIpv6: false, isIp: parseCanonicalIpv4(host) !== null };
}

/**
 * Extracts normalized lowercase hostnames from URLs, host[:port] tokens, or comma/whitespace-delimited lists.
 */
export function extractNormalizedHostnames(rawValues: Array<string | undefined | null>): Set<string> {
  const hosts = new Set<string>();
  for (const raw of rawValues) {
    if (typeof raw !== 'string') continue;
    const tokens = raw.split(/[\s,;]+/);
    for (const token of tokens) {
      const trimmed = token.trim().toLowerCase();
      if (!trimmed) continue;
      if (trimmed.includes('://')) {
        try {
          const parsedUrl = new URL(trimmed);
          const cleanHost = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
          if (cleanHost) hosts.add(cleanHost);
        } catch {
          // Ignore malformed URL entries
        }
        continue;
      }
      const parsed = parseTargetHost(trimmed);
      if (parsed?.hostname) {
        hosts.add(parsed.hostname.toLowerCase().replace(/\.+$/, ''));
      } else if (/^[a-z0-9.-]+$/.test(trimmed)) {
        hosts.add(trimmed.replace(/\.+$/, ''));
      }
    }
  }
  return hosts;
}

/**
 * Collects all self-hosted and ingress hostnames that the Gateway must never forward to.
 */
export function collectGatewaySelfHosts(
  incomingReqUrl: URL,
  env?: Partial<Bindings>,
  hostHeader?: string | null
): Set<string> {
  return extractNormalizedHostnames([
    incomingReqUrl.hostname,
    hostHeader,
    env?.GATEWAY_SELF_HOSTS,
    env?.SELF_DOMAINS,
    env?.DATA_PLANE_URL,
    env?.CONTROL_PLANE_URL
  ]);
}

/**
 * Constructs an upstream HTTPS URL from scratch using a validated ParsedHost and
 * performs post-construction Fail-Closed verification to guarantee the outbound URL
 * never silently falls back to the Gateway host or an unexpected scheme/origin,
 * while preserving valid request paths (including leading double-slash paths).
 */
export function buildValidatedUpstreamUrl(
  parsedTarget: ParsedHost,
  incomingReqUrl: URL,
  extraBlockedHosts?: Iterable<string>
): URL | null {
  const hostForUrl = parsedTarget.isIpv6 ? `[${parsedTarget.hostname}]` : parsedTarget.hostname;
  const origin = parsedTarget.port ? `https://${hostForUrl}:${parsedTarget.port}` : `https://${hostForUrl}`;

  let url: URL;
  try {
    // Assign pathname and search onto the pre-validated origin so paths like `//v1/items`
    // are never interpreted as protocol-relative URLs that override the upstream host.
    url = new URL(origin);
    url.pathname = incomingReqUrl.pathname;
    url.search = incomingReqUrl.search;
  } catch {
    return null;
  }

  // Strip chaos token query param to prevent leaking credentials to upstream service
  url.searchParams.delete('token');

  if (url.protocol !== 'https:' || url.username !== '' || url.password !== '') {
    return null;
  }

  const expectedPort = parsedTarget.port === '443' ? '' : parsedTarget.port;
  if (url.port !== expectedPort) {
    return null;
  }

  if (parsedTarget.isIpv6) {
    if (!url.hostname.startsWith('[') || !url.hostname.endsWith(']')) {
      return null;
    }
    const expectedWords = parseIpv6Words(parsedTarget.hostname);
    const actualWords = parseIpv6Words(url.hostname);
    if (!expectedWords || !actualWords) return null;
    for (let i = 0; i < 8; i++) {
      if (expectedWords[i] !== actualWords[i]) return null;
    }
    if (!isSafeTargetHost(url.hostname, extraBlockedHosts)) return null;
  } else {
    if (url.hostname.toLowerCase() !== parsedTarget.hostname) {
      return null;
    }
    if (!isSafeTargetHost(url.hostname, extraBlockedHosts)) {
      return null;
    }
  }

  return url;
}

/**
 * Zero-Trust Second-Layer Guardrail:
 * Validates target host to prevent SSRF against loopback, cloud metadata, private RFC1918 subnets,
 * official service domains, or self-hosted Gateway/Control Plane domains.
 * Mirrors the Control Plane target host acceptance contract exactly.
 */
export function isSafeTargetHost(rawHost: string, extraBlockedHosts?: Iterable<string>): boolean {
  const parsed = parseTargetHost(rawHost);
  if (!parsed) return false;

  const { hostname, isIpv6, isIp } = parsed;

  if (extraBlockedHosts) {
    const normalizedBlocked = extractNormalizedHostnames(Array.from(extraBlockedHosts));
    if (normalizedBlocked.has(hostname)) return false;
  }

  // 1. IPv6 address (bracketed or bare)
  if (isIpv6) {
    return isValidIpv6(hostname) && !isPrivateIp(hostname);
  }

  // 2. Canonical dotted-decimal IPv4 address
  if (isIp) {
    return !isPrivateIp(hostname);
  }

  // 3. Length checks
  if (hostname.length === 0 || hostname.length > 253) return false;

  // 4. Block localhost, internal, metadata domains
  const blockedExact = new Set([
    'localhost',
    'metadata',
    'metadata.google.internal',
    'instance-data',
    'router',
    'gateway',
    'broadcasthost'
  ]);
  if (blockedExact.has(hostname)) return false;

  // Block self-referencing service domains and worker-to-worker routing loop candidates.
  const blockedSelfDomains = new Set([
    'gateway.andrewwangdev.com',
    'panic.andrewwangdev.com',
    'panic.design',
    'gateway.panic.design'
  ]);
  if (blockedSelfDomains.has(hostname) || hostname.endsWith('.workers.dev')) return false;

  const blockedSuffixes = [
    '.localhost',
    '.local',
    '.internal',
    '.arpa',
    '.invalid',
    '.test',
    '.example',
    '.onion',
    '.corp',
    '.home',
    '.lan'
  ];
  for (const suffix of blockedSuffixes) {
    if (hostname.endsWith(suffix)) return false;
  }

  // 5. Reject non-canonical / obfuscated numeric IP literals (octal, hex, integer, malformed IPv4)
  if (/^[0-9.]+$/.test(hostname) || /^0x[0-9a-f.]+$/i.test(hostname)) {
    return false;
  }

  // 6. FQDN syntax (must have at least one dot; TLD must not be pure numeric or hex octet)
  if (!hostname.includes('.')) return false;
  const labels = hostname.split('.');
  if (labels.some(l => l.length === 0 || l.length > 63)) return false;
  if (/^(\d+|0x[0-9a-f]+)$/i.test(labels[labels.length - 1])) return false;
  for (const label of labels) {
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label)) return false;
  }

  return true;
}

export function parseIpv6Words(ip: string): number[] | null {
  if (!ip || typeof ip !== 'string') return null;

  let clean = ip.trim().toLowerCase();
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }

  // Handle embedded IPv4 at the end (e.g. ::ffff:192.168.1.1 or 0:0:0:0:0:ffff:127.0.0.1)
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes('.')) {
    const v4Part = clean.slice(lastColon + 1);
    const b = parseCanonicalIpv4(v4Part);
    if (!b) return null;
    const word1 = (b[0] << 8) | b[1];
    const word2 = (b[2] << 8) | b[3];
    clean = `${clean.slice(0, lastColon)}:${word1.toString(16)}:${word2.toString(16)}`;
  }

  const doubleColonIdx = clean.indexOf('::');
  if (doubleColonIdx !== -1) {
    if (clean.indexOf('::', doubleColonIdx + 2) !== -1) return null; // Only one "::" allowed
    const leftStr = clean.slice(0, doubleColonIdx);
    const rightStr = clean.slice(doubleColonIdx + 2);
    const leftWords = leftStr ? leftStr.split(':') : [];
    const rightWords = rightStr ? rightStr.split(':') : [];
    const missing = 8 - (leftWords.length + rightWords.length);
    if (missing < 1) return null;
    clean = [...leftWords, ...new Array(missing).fill('0'), ...rightWords].join(':');
  }

  const parts = clean.split(':');
  if (parts.length !== 8) return null;
  const words: number[] = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/i.test(p)) return null;
    words.push(parseInt(p, 16));
  }
  return words;
}

export function isPrivateIp(ip: string): boolean {
  if (!ip || typeof ip !== 'string') return true;
  let clean = ip.trim().toLowerCase();
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }

  // IPv6 checks (handles full normalization)
  if (clean.includes(':')) {
    const words = parseIpv6Words(clean);
    if (!words) return true; // Malformed IPv6, reject as unsafe

    // 1. Unspecified address (::/128)
    if (words.every(w => w === 0)) return true;

    // 2. Loopback address (::1/128)
    if (words.slice(0, 7).every(w => w === 0) && words[7] === 1) return true;

    // 3. IPv4-mapped IPv6 (::ffff:0:0/96 or ::ffff:a.b.c.d)
    if (words.slice(0, 5).every(w => w === 0) && words[5] === 0xffff) {
      const b0 = (words[6] >> 8) & 0xff;
      const b1 = words[6] & 0xff;
      const b2 = (words[7] >> 8) & 0xff;
      const b3 = words[7] & 0xff;
      return isPrivateIpv4Octets(b0, b1, b2, b3);
    }

    // 4. IPv4-compatible IPv6 (::/96 - deprecated RFC 4291)
    if (words.slice(0, 6).every(w => w === 0) && (words[6] !== 0 || words[7] > 1)) {
      const b0 = (words[6] >> 8) & 0xff;
      const b1 = words[6] & 0xff;
      const b2 = (words[7] >> 8) & 0xff;
      const b3 = words[7] & 0xff;
      return isPrivateIpv4Octets(b0, b1, b2, b3);
    }

    // 5. Unique Local Addresses (ULA, fc00::/7 -> fc00..fdff)
    if ((words[0] & 0xfe00) === 0xfc00) return true;

    // 6. Link-Local Unicast (fe80::/10 -> fe80..febf)
    if ((words[0] & 0xffc0) === 0xfe80) return true;

    // 7. Site-Local (deprecated RFC 3879, fec0::/10 -> fec0..feff)
    if ((words[0] & 0xffc0) === 0xfec0) return true;

    // 8. Multicast (ff00::/8)
    if ((words[0] & 0xff00) === 0xff00) return true;

    // 9. Discard prefix (100::/64, RFC 6666)
    if (words[0] === 0x100 && words[1] === 0 && words[2] === 0 && words[3] === 0) return true;

    // 10. Documentation prefix (2001:db8::/32, RFC 3849)
    if (words[0] === 0x2001 && words[1] === 0x0db8) return true;

    // 11. Benchmarking (2001:2::/48, RFC 5180)
    if (words[0] === 0x2001 && words[1] === 0x0002) return true;

    // 12. 6to4 (2002::/16, RFC 3056)
    if (words[0] === 0x2002) {
      const b0 = (words[1] >> 8) & 0xff;
      const b1 = words[1] & 0xff;
      const b2 = (words[2] >> 8) & 0xff;
      const b3 = words[2] & 0xff;
      return isPrivateIpv4Octets(b0, b1, b2, b3);
    }

    // 13. NAT64 Well-Known Prefix (64:ff9b::/96, RFC 6052)
    if (words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) {
      const b0 = (words[6] >> 8) & 0xff;
      const b1 = words[6] & 0xff;
      const b2 = (words[7] >> 8) & 0xff;
      const b3 = words[7] & 0xff;
      return isPrivateIpv4Octets(b0, b1, b2, b3);
    }

    // 14. NAT64 Local-Use Prefix (64:ff9b:1::/48, RFC 8215)
    if (words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0x0001) {
      return true;
    }

    // 15. Teredo Prefix (2001::/32, RFC 4380)
    if (words[0] === 0x2001 && words[1] === 0x0000) {
      const s0 = (words[2] >> 8) & 0xff;
      const s1 = words[2] & 0xff;
      const s2 = (words[3] >> 8) & 0xff;
      const s3 = words[3] & 0xff;
      if (isPrivateIpv4Octets(s0, s1, s2, s3)) return true;

      const b0 = ((words[6] >> 8) & 0xff) ^ 0xff;
      const b1 = (words[6] & 0xff) ^ 0xff;
      const b2 = ((words[7] >> 8) & 0xff) ^ 0xff;
      const b3 = (words[7] & 0xff) ^ 0xff;
      return isPrivateIpv4Octets(b0, b1, b2, b3);
    }

    return false;
  }

  // Integer IPv4 representation (e.g. 2130706433)
  if (/^\d+$/.test(clean)) {
    const num = Number(clean);
    if (!isNaN(num) && num >= 0 && num <= 0xffffffff) {
      return isPrivateIpv4Octets((num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255);
    }
    return true;
  }

  // Canonical IPv4 check first
  const canonicalV4 = parseCanonicalIpv4(clean);
  if (canonicalV4) {
    return isPrivateIpv4Octets(canonicalV4[0], canonicalV4[1], canonicalV4[2], canonicalV4[3]);
  }

  // Obfuscated octal/hex IPv4 octets: validate strictly without permissive parseInt truncation
  const rawParts = clean.split('.');
  if (rawParts.length !== 4) return true;

  const parts: number[] = [];
  for (const part of rawParts) {
    let val: number;
    if (/^0x[0-9a-f]+$/.test(part)) {
      val = parseInt(part, 16);
    } else if (/^0[0-7]+$/.test(part)) {
      val = parseInt(part, 8);
    } else if (/^(0|[1-9]\d{0,2})$/.test(part)) {
      val = Number(part);
    } else {
      return true;
    }
    if (isNaN(val) || val < 0 || val > 255) return true;
    parts.push(val);
  }

  return isPrivateIpv4Octets(parts[0], parts[1], parts[2], parts[3]);
}

const worker = {
  fetch: app.fetch,
  request: app.request.bind(app) as typeof app.request,
  async scheduled(
    _controller: ScheduledController,
    env: Bindings,
    _ctx: ExecutionContext
  ): Promise<void> {
    const result = await purgeExpiredChaosLogs(env.DB);
    console.log('[ChaosLog Retention]', JSON.stringify(result));
  }
};

export { app };
export default worker;
