import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import app, { isSafeTargetHost, isPrivateIp, parseTargetHost, buildValidatedUpstreamUrl, sanitizeTargetUrl, collectGatewaySelfHosts, _clearRevocationCache, checkDomainDnsSafety, checkTokenRateLimit, _getTelemetryThrottleCacheSize, _getDnsCacheEntry } from '../src/index';
import { SignJWT } from 'jose';

const TEST_SECRET = 'mock-test-secret-for-vitest-suite-only-hs256-signature-key-256bit';
const realGlobalFetch = globalThis.fetch;

function createDefaultGatewayFetchMock(): typeof fetch {
  return vi.fn(async (input: RequestInfo | URL) => {
    const urlStr = typeof input === 'string'
      ? input
      : input instanceof URL
        ? input.toString()
        : input.url;

    const parsed = new URL(urlStr);

    if (parsed.hostname === 'cloudflare-dns.com' && parsed.pathname === '/dns-query') {
      const domain = parsed.searchParams.get('name') ?? 'jsonplaceholder.typicode.com';
      const recordType = (parsed.searchParams.get('type') ?? 'A').toUpperCase();
      if (recordType === 'A') {
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [{ name: domain, type: 1, data: '93.184.216.34' }],
          }),
          { status: 200, headers: { 'content-type': 'application/dns-json' } },
        );
      }
      return new Response(
        JSON.stringify({ Status: 0 }),
        { status: 200, headers: { 'content-type': 'application/dns-json' } },
      );
    }

    if (parsed.hostname === 'jsonplaceholder.typicode.com') {
      return new Response(
        JSON.stringify({ ok: true }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }

    throw new Error(`Unexpected external fetch in unit test: ${urlStr}`);
  }) as unknown as typeof fetch;
}

async function generateTestToken(overrides: Record<string, any> = {}, secretStr: string = TEST_SECRET) {
  const secret = new TextEncoder().encode(secretStr);
  const payload = {
    tokenId: 'token-test-123',
    targetHost: 'jsonplaceholder.typicode.com',
    fault: 'latency',
    latency: 50,
    jitter: 0,
    distribution: 'Uniform',
    userId: 'user-test-456',
    issuedWithSalt: 0,
    ...overrides
  };

  return await new SignJWT(payload)
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(secret);
}

describe('Data Plane: Target Host & SSRF Guardrails', () => {
  it('should block private IPv4 loopback and internal subnets', () => {
    expect(isSafeTargetHost('127.0.0.1')).toBe(false);
    expect(isSafeTargetHost('127.0.0.1:8080')).toBe(false);
    expect(isSafeTargetHost('10.0.0.1')).toBe(false);
    expect(isSafeTargetHost('172.16.0.1')).toBe(false);
    expect(isSafeTargetHost('192.168.1.1')).toBe(false);
    expect(isSafeTargetHost('169.254.169.254')).toBe(false); // Cloud metadata
    expect(isSafeTargetHost('0.0.0.0')).toBe(false);
  });

  it('should block private IPv6 addresses in brackets or bare', () => {
    expect(isSafeTargetHost('::1')).toBe(false);
    expect(isSafeTargetHost('[::1]')).toBe(false);
    expect(isSafeTargetHost('[::1]:8080')).toBe(false);
    expect(isSafeTargetHost('fe80::1')).toBe(false);
    expect(isSafeTargetHost('fc00::1')).toBe(false);
  });

  it('should block forbidden internal hostnames and suffixes', () => {
    expect(isSafeTargetHost('localhost')).toBe(false);
    expect(isSafeTargetHost('metadata')).toBe(false);
    expect(isSafeTargetHost('instance-data')).toBe(false);
    expect(isSafeTargetHost('server.local')).toBe(false);
    expect(isSafeTargetHost('app.internal')).toBe(false);
    expect(isSafeTargetHost('service.lan')).toBe(false);
    // Self-referencing service domains & worker loop prevention
    expect(isSafeTargetHost('gateway.andrewwangdev.com')).toBe(false);
    expect(isSafeTargetHost('panic.andrewwangdev.com')).toBe(false);
    expect(isSafeTargetHost('panic.design')).toBe(false);
    expect(isSafeTargetHost('gateway.panic.design')).toBe(false);
    expect(isSafeTargetHost('other-worker.workers.dev')).toBe(false);
    expect(isSafeTargetHost('custom-app.workers.dev')).toBe(false);
    expect(isSafeTargetHost('api.andrewwangdev.com')).toBe(true);
  });

  it('should block URI paths, queries, fragments, credentials, and invalid ports', () => {
    expect(isSafeTargetHost('example.com/api')).toBe(false);
    expect(isSafeTargetHost('example.com:/api')).toBe(false);
    expect(isSafeTargetHost('example.com?query=1')).toBe(false);
    expect(isSafeTargetHost('example.com#section')).toBe(false);
    expect(isSafeTargetHost('user@example.com')).toBe(false);
    expect(isSafeTargetHost('example.com:invalidPort')).toBe(false);
    expect(isSafeTargetHost('example.com:999999')).toBe(false);
    expect(isSafeTargetHost('example.com:0')).toBe(false);
  });

  it('should allow valid public domains and public IPs (with or without custom ports)', () => {
    expect(isSafeTargetHost('jsonplaceholder.typicode.com')).toBe(true);
    expect(isSafeTargetHost('api.example.com:8080')).toBe(true);
    expect(isSafeTargetHost('1.1.1.1')).toBe(true);
    expect(isSafeTargetHost('8.8.8.8:443')).toBe(true);
    expect(isSafeTargetHost('[2606:4700:4700::1111]')).toBe(true);
    expect(isSafeTargetHost('[2606:4700:4700::1111]:8443')).toBe(true);
    expect(isSafeTargetHost('2606:4700::1111')).toBe(true);
    expect(isSafeTargetHost('123.example.com')).toBe(true);
  });

  it('should block obfuscated octal, hex, integer, and mapped IPv6 SSRF hosts', () => {
    expect(isSafeTargetHost('0177.0.0.1')).toBe(false);
    expect(isSafeTargetHost('0x7f.0.0.1')).toBe(false);
    expect(isSafeTargetHost('2130706433')).toBe(false);
    expect(isSafeTargetHost('::ffff:7f00:0001')).toBe(false);
    expect(isSafeTargetHost('[::ffff:7f00:0001]')).toBe(false);
    expect(isSafeTargetHost('fec0::1')).toBe(false);
    expect(isSafeTargetHost('0:0:0:0:0:0:0:1')).toBe(false);
  });

  it('enforces strict canonical host contract matching Control Plane parity matrix', () => {
    const cases: Array<[string, boolean]> = [
      ['example.com', true],
      ['EXAMPLE.COM', true],
      ['api.example.com:8443', true],
      ['123.example.com', true],
      ['1.1.1.1', true],
      ['8.8.8.8:443', true],
      ['93.184.216.34:8080', true],
      ['2606:4700:4700::1111', true],
      ['[2606:4700:4700::1111]', true],
      ['[2606:4700:4700::1111]:8443', true],
      ['::ffff:1.1.1.1', true],
      ['[::ffff:1.1.1.1]', true],
      ['[::ffff:1.1.1.1]:8443', true],
      ['01.1.1.1', false],
      ['019.1.1.1', false],
      ['0177.0.0.1', false],
      ['0x01.1.1.1', false],
      ['0x7f.0.0.1', false],
      ['16843009', false],
      ['2130706433', false],
      ['1.1.1', false],
      ['1.1.1.1.1', false],
      ['256.1.1.1', false],
      ['::ffff:127.0.0.1', false],
      ['[::ffff:127.0.0.1]', false],
      ['::ffff:169.254.169.254', false],
      ['::ffff:0177.0.0.1', false],
      ['[::ffff:01.1.1.1]', false],
      ['example.com:0', false],
      ['example.com:080', false],
      ['example.com:65536', false],
      ['[2606:4700::1111]:080', false],
      ['example.com.', false],
      ['example .com', false],
      ['[example.com]', false],
      ['example.com]', false],
      ['gateway.andrewwangdev.com', false],
      ['panic.andrewwangdev.com', false],
      ['panic.design', false],
      ['gateway.panic.design', false],
      ['demo.workers.dev', false],
    ];

    for (const [host, expected] of cases) {
      expect(isSafeTargetHost(host), `host=${host}`).toBe(expected);
    }

    expect(isPrivateIp('019.1.1.1')).toBe(true);
    expect(isPrivateIp('0xzz.1.1.1')).toBe(true);
  });

  it('constructs validated upstream URLs from scratch and fails closed on invalid targets', () => {
    const incoming = new URL('https://gateway.andrewwangdev.com/v1/items?token=secret&page=2');

    const v4Parsed = parseTargetHost('1.1.1.1:8443')!;
    const v4Url = buildValidatedUpstreamUrl(v4Parsed, incoming);
    expect(v4Url?.toString()).toBe('https://1.1.1.1:8443/v1/items?page=2');

    const v6Parsed = parseTargetHost('[2606:4700:4700::1111]:8443')!;
    const v6Url = buildValidatedUpstreamUrl(v6Parsed, incoming);
    expect(v6Url?.toString()).toBe('https://[2606:4700:4700::1111]:8443/v1/items?page=2');

    const mappedV6Parsed = parseTargetHost('::ffff:1.1.1.1')!;
    const mappedV6Url = buildValidatedUpstreamUrl(mappedV6Parsed, incoming);
    expect(mappedV6Url).not.toBeNull();
    expect(mappedV6Url!.hostname).toBe('[::ffff:101:101]');

    // Self-domain must fail closed and never silently fall back to incoming Gateway host
    const selfHost = buildValidatedUpstreamUrl(
      { hostname: 'gateway.andrewwangdev.com', port: '', isIpv6: false, isIp: false },
      incoming
    );
    expect(selfHost).toBeNull();

    // Malformed hostname must fail closed
    const badHost = buildValidatedUpstreamUrl(
      { hostname: 'bad host with spaces', port: '', isIpv6: false, isIp: false },
      incoming
    );
    expect(badHost).toBeNull();
  });
});

describe('Data Plane: Gateway Ingress & Fault Engine', () => {
  beforeEach(() => {
    _clearRevocationCache();
    vi.clearAllMocks();
    globalThis.fetch = createDefaultGatewayFetchMock();
  });

  afterEach(() => {
    globalThis.fetch = realGlobalFetch;
  });

  const defaultMockDb = {
    prepare: () => ({
      bind: () => ({
        first: async () => ({ jwtSalt: 0, isRevoked: 0 }),
        run: async () => ({ success: true })
      })
    })
  };

  const mockEnv = {
    CHAOS_JWT_SECRET: TEST_SECRET,
    DB: defaultMockDb as any
  };

  it('should reject request when token is missing', async () => {
    const res = await app.request('https://gateway.andrewwangdev.com/', {}, mockEnv);
    expect(res.status).toBe(401);
    expect(await res.text()).toContain('Missing Chaos Token');
  });

  it('should reject request when token signature is invalid or expired', async () => {
    const invalidToken = await generateTestToken({}, 'wrong-signature-secret-key-123456');
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${invalidToken}`, {}, mockEnv);
    expect(res.status).toBe(401);
    expect(await res.text()).toContain('Invalid or Expired Chaos Token');
  });

  it('should reject request when token targetHost is a private SSRF address', async () => {
    const ssrfToken = await generateTestToken({ targetHost: '127.0.0.1:8080' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${ssrfToken}`, {}, mockEnv);
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('Forbidden Target Host (SSRF Blocked)');
  });

  it('should inject 429 Rate Limit error with telemetry headers', async () => {
    const token = await generateTestToken({ fault: '429' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
    expect(res.status).toBe(429);
    
    const body = await res.json() as any;
    expect(body.error.code).toBe('rate_limit_exceeded');
    expect(res.headers.get('x-panic-colo')).toBeDefined();
    expect(res.headers.get('x-panic-t2')).toBe('0');
  });

  it('should inject 502 Bad Gateway error with simulated connection refused', async () => {
    const token = await generateTestToken({ fault: '502' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
    expect(res.status).toBe(502);
    
    const body = await res.json() as any;
    expect(body.error.code).toBe('bad_gateway');
    expect(body.error.reason).toContain('Chaos Intercept');
    expect(res.headers.get('x-panic-colo')).toBeDefined();
  });

  it('should sanitize 502 response when upstream origin connection fails', async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockRejectedValueOnce(new TypeError('connect ECONNREFUSED 2606:4700::1111:443')) as unknown as typeof fetch;
    try {
      const token = await generateTestToken({ 
        targetHost: '2606:4700::1111',
        fault: 'latency',
        latency: 0
      });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(502);
      const body = await res.json() as any;
      expect(body.error.code).toBe('bad_gateway');
      expect(body.error.message).toContain('Edge proxy was unable to establish a connection');
      expect(body.error.target).toBe('2606:4700::1111');
      expect(res.headers.get('content-type')).toContain('application/json');
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('UPSTREAM_ERROR');
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('should fail closed (503) when D1 revocation check throws a database error', async () => {
    const token = await generateTestToken({ fault: '429' });
    const failingDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            first: async () => {
              throw new Error('D1 connection timeout');
            },
            run: async () => {
              throw new Error('D1 write timeout');
            }
          })
        })
      } as any
    };

    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, failingDbEnv);
    expect(res.status).toBe(503);
    expect(await res.text()).toContain('Revocation check unavailable');
  });

  it('should reject revoked token when D1 returns isRevoked=1', async () => {
    const token = await generateTestToken({ fault: '429', issuedWithSalt: 1 });
    const revokedDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            first: async () => ({ jwtSalt: 1, isRevoked: 1 })
          })
        })
      } as any
    };

    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, revokedDbEnv);
    expect(res.status).toBe(401);
    expect(await res.text()).toContain('Token has been revoked');
  });

  it('should reject revoked token when D1 returns isRevoked=true (boolean compatibility)', async () => {
    const token = await generateTestToken({ fault: '429', issuedWithSalt: 1 });
    const revokedDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            first: async () => ({ jwtSalt: 1, githubId: 123, isRevoked: true })
          })
        })
      } as any
    };

    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, revokedDbEnv);
    expect(res.status).toBe(401);
    expect(await res.text()).toContain('Token has been revoked');
  });

  it('should reject token belonging to a deleted user (githubId=null) on both cold read and cache hit', async () => {
    const token = await generateTestToken({ fault: '429', tokenId: 'tok-deleted-user', issuedWithSalt: 0 });
    let d1Reads = 0;
    const deletedUserDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            first: async () => {
              d1Reads++;
              return { jwtSalt: 0, githubId: null, isRevoked: 0 };
            }
          })
        })
      } as any
    };

    const res1 = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, deletedUserDbEnv);
    expect(res1.status).toBe(401);
    expect(await res1.text()).toContain('Token or User not found');
    expect(d1Reads).toBe(1);

    // Second request hits revocation micro-cache and must still reject with 401
    const res2 = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, deletedUserDbEnv);
    expect(res2.status).toBe(401);
    expect(await res2.text()).toContain('Token or User not found');
    expect(d1Reads).toBe(1);
  });

  it('should reject non-canonical octal IPv4 targetHost in JWT with 400 and never proxy to Gateway host', async () => {
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy as unknown as typeof fetch;

    const badToken = await generateTestToken({ targetHost: '019.1.1.1', fault: 'latency', latency: 0 });
    const res = await app.request(`https://gateway.andrewwangdev.com/test?token=${badToken}`, {}, mockEnv);
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('Forbidden Target Host (SSRF Blocked)');
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('should sanitize sensitive query parameters in target URLs', () => {
    expect(sanitizeTargetUrl('https://api.example.com/pay?token=secret123&user=john'))
      .toBe('https://api.example.com/pay?token=%5BREDACTED%5D&user=john');
    expect(sanitizeTargetUrl('https://api.example.com/v1?api_key=sk-123456&debug=true'))
      .toBe('https://api.example.com/v1?api_key=%5BREDACTED%5D&debug=true');
    expect(sanitizeTargetUrl('https://api.example.com/webhook?password=mypassword'))
      .toBe('https://api.example.com/webhook?password=%5BREDACTED%5D');
    expect(sanitizeTargetUrl('invalid-url?token=xyz'))
      .toContain('[REDACTED]');
  });

  it('should execute asynchronous telemetry with structured fields into D1', async () => {
    const executedQueries: string[] = [];
    const boundArgs: any[][] = [];

    const mockDb = {
      prepare: (sql: string) => {
        executedQueries.push(sql);
        return {
          bind: (...args: any[]) => {
            boundArgs.push(args);
            return {
              run: async () => ({ success: true }),
              first: async () => ({ jwtSalt: 0, isRevoked: 0 })
            };
          }
        };
      }
    };

    const token = await generateTestToken({ fault: '429', source: 'AGENT_API', tokenHint: 'cly12345...' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: mockDb as any
    });
    expect(res.status).toBe(429);
    
    // Verify that D1 statements were prepared (Token update, ChaosLog insert, Usage upsert)
    expect(executedQueries.some(q => q.includes('INSERT INTO ChaosLog'))).toBe(true);
    expect(executedQueries.some(q => q.includes('UPDATE Token SET lastUsedAt'))).toBe(true);
  });

  it('should authenticate via X-Chaos-Token header', async () => {
    const token = await generateTestToken({ fault: '429' });
    const res = await app.request('https://gateway.andrewwangdev.com/', {
      headers: { 'X-Chaos-Token': token }
    }, mockEnv);
    expect(res.status).toBe(429);
  });

  it('should inject 444 No Response when fault is 444', async () => {
    const token = await generateTestToken({ fault: '444' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
    expect(res.status).toBe(444);
    expect(await res.text()).toBe('');
  });

  it('should authenticate with CHAOS_JWT_SECRET when configured', async () => {
    const customSecret = 'custom-chaos-secret-key-1234567890-test';
    const customToken = await generateTestToken({ fault: '429' }, customSecret);
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${customToken}`, {}, {
      CHAOS_JWT_SECRET: customSecret,
      DB: defaultMockDb as any
    });
    expect(res.status).toBe(429);
  });

  it('should fail closed (500) when CHAOS_JWT_SECRET is missing', async () => {
    const token = await generateTestToken({ fault: '502' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, {
      AUTH_SECRET: TEST_SECRET, // Even if AUTH_SECRET is provided, Gateway MUST refuse without CHAOS_JWT_SECRET
      DB: defaultMockDb as any
    });
    expect(res.status).toBe(500);
    expect(await res.text()).toContain('Panic Gateway: CHAOS_JWT_SECRET not configured (Fail-Closed)');
  });

  it('should support CORS preflight OPTIONS request with allow headers', async () => {
    const res = await app.request('https://gateway.andrewwangdev.com/test', {
      method: 'OPTIONS',
      headers: {
        'Origin': 'https://panic.andrewwangdev.com',
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'X-Chaos-Token, Authorization'
      }
    }, mockEnv);
    expect(res.status).toBe(204);
    expect(res.headers.get('access-control-allow-origin')).toBe('https://panic.andrewwangdev.com');
    expect(res.headers.get('access-control-allow-methods')).toContain('GET');
  });

  it('should authenticate with case-insensitive lowercase bearer authorization header', async () => {
    const token = await generateTestToken({ fault: '429' });
    const res = await app.request('https://gateway.andrewwangdev.com/', {
      headers: { 'authorization': `bearer ${token}` }
    }, mockEnv);
    expect(res.status).toBe(429);
  });

  it('should broadly sanitize access_token, client_secret, and sensitive credentials in target URL', () => {
    const url = 'https://api.example.com/v1/user?access_token=secret123&client_secret=topsecret&api_key=mykey&normal=1';
    const sanitized = sanitizeTargetUrl(url);
    expect(sanitized).toContain('access_token=%5BREDACTED%5D');
    expect(sanitized).toContain('client_secret=%5BREDACTED%5D');
    expect(sanitized).toContain('api_key=%5BREDACTED%5D');
    expect(sanitized).toContain('normal=1');
  });

  it('should leverage revocation micro-cache to prevent duplicate D1 queries within TTL', async () => {
    let d1QueryCount = 0;
    const trackingDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            run: async () => ({ success: true }),
            first: async () => {
              d1QueryCount++;
              return { jwtSalt: 0, isRevoked: 0 };
            }
          })
        })
      } as any
    };

    const token = await generateTestToken({ fault: '429', tokenId: 'token-cached-unique' });
    // First request -> Cache Miss, queries D1
    const res1 = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, trackingDbEnv);
    expect(res1.status).toBe(429);
    expect(d1QueryCount).toBe(1);

    // Second request within 5s -> Cache Hit, does NOT query D1
    const res2 = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, trackingDbEnv);
    expect(res2.status).toBe(429);
    expect(d1QueryCount).toBe(1);
  });

  it('should clamp x-panic-t2 header to non-negative (>= 0) even when jitter > latency', async () => {
    const mockEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            run: async () => ({ success: true }),
            first: async () => ({ jwtSalt: 0, isRevoked: 0 })
          })
        })
      } as any
    };

    // Set large jitter and small base latency
    const token = await generateTestToken({ fault: 'latency', latency: 10, jitter: 1000, distribution: 'Uniform' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
    const t2Header = res.headers.get('x-panic-t2');
    expect(t2Header).toBeDefined();
    const t2 = Number(t2Header);
    expect(t2).toBeGreaterThanOrEqual(0);
  });

  it('should throttle Token.lastUsedAt updates to at most once per minute', async () => {
    let updateTokenCount = 0;
    const trackingDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: (sql: string) => ({
          bind: () => ({
            run: async () => {
              if (sql.includes('UPDATE Token SET lastUsedAt')) {
                updateTokenCount++;
              }
              return { success: true };
            },
            first: async () => ({ jwtSalt: 0, isRevoked: 0 })
          })
        })
      } as any
    };

    const token = await generateTestToken({ fault: '429', tokenId: 'token-throttle-test' });
    // First request -> updates Token.lastUsedAt
    await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, trackingDbEnv);
    expect(updateTokenCount).toBe(1);

    // Second request within 60s -> skips Token.lastUsedAt update
    await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, trackingDbEnv);
    expect(updateTokenCount).toBe(1);
  });

  it('should fail closed (500) when D1 database binding is missing', async () => {
    const token = await generateTestToken({ fault: '429' });
    const noDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: null as any
    };
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, noDbEnv);
    expect(res.status).toBe(500);
    expect(await res.text()).toContain('Panic Gateway: Database binding required');
  });

  it('should strip Authorization header when Bearer token matches case-insensitively with variable spacing', async () => {
    let capturedHeaders: Headers | null = null;
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 0,
          Answer: [{ type: 1, data: '93.184.216.34' }]
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      capturedHeaders = req.headers;
      return new Response('upstream ok', { status: 200 });
    });

    try {
      const token = await generateTestToken({ fault: 'none' });
      // Case 1: lowercase 'bearer' with multiple spaces
      await app.request('https://gateway.andrewwangdev.com/', {
        headers: {
          'Authorization': `bearer   ${token}`,
          'X-Custom-Header': 'keep-me'
        }
      }, mockEnv);

      expect(capturedHeaders).toBeDefined();
      expect((capturedHeaders as any)?.get('Authorization')).toBeNull();
      expect((capturedHeaders as any)?.get('X-Custom-Header')).toBe('keep-me');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should preserve upstream Authorization header when using X-Chaos-Token', async () => {
    let capturedHeaders: Headers | null = null;
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 0,
          Answer: [{ type: 1, data: '93.184.216.34' }]
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      capturedHeaders = req.headers;
      return new Response('upstream ok', { status: 200 });
    });

    try {
      const token = await generateTestToken({ fault: 'none' });
      await app.request('https://gateway.andrewwangdev.com/', {
        headers: {
          'X-Chaos-Token': token,
          'Authorization': 'Bearer upstream-api-key-12345'
        }
      }, mockEnv);

      expect(capturedHeaders).toBeDefined();
      expect((capturedHeaders as any)?.get('Authorization')).toBe('Bearer upstream-api-key-12345');
      expect((capturedHeaders as any)?.get('X-Chaos-Token')).toBeNull();
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should recognize extended North America PoPs (DFW, ATL, MIA) for Cross-Region scope', async () => {
    const token = await generateTestToken({ scope: 'Cross-Region', fault: '429' });
    // Non-NA client visiting DFW edge PoP -> should inject fault (not fail-open)
    const req = new Request(`https://gateway.andrewwangdev.com/?token=${token}`, {
      headers: {
        'cf-ray': '8f1234567890-DFW'
      }
    });
    // Mock cf object
    Object.defineProperty(req, 'cf', {
      value: { colo: 'DFW', continent: 'AS' },
      writable: true
    });

    const res = await app.fetch(req, mockEnv);
    expect(res.status).toBe(429);
    expect(res.headers.get('x-panic-colo')).toBe('DFW');
  });

  it('should reject uncompressed and heterogeneous IPv6 loopback targets (SSRF defense)', async () => {
    expect(isPrivateIp('0000:0000:0000:0000:0000:0000:0000:0001')).toBe(true);
    expect(isPrivateIp('[0000:0000:0000:0000:0000:0000:0000:0001]')).toBe(true);
    expect(isPrivateIp('0:0:0:0:0:ffff:127.0.0.1')).toBe(true);
    expect(isPrivateIp('0000:0000:0000:0000:0000:ffff:7f00:0001')).toBe(true);
    expect(isSafeTargetHost('[0000:0000:0000:0000:0000:0000:0000:0001]')).toBe(false);

    const token = await generateTestToken({ targetHost: '[0000:0000:0000:0000:0000:0000:0000:0001]' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
    expect(res.status).toBe(400);
    const body = await res.text();
    expect(body).toContain('Forbidden Target Host (SSRF Blocked)');
  });

  it('should block DNS rebinding via DoH resolution check', async () => {
    const originalFetch = globalThis.fetch;
    // Mock DoH query returning a private IP for an attacker-controlled domain
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 0,
          Answer: [{ type: 1, data: '169.254.169.254' }]
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('upstream ok', { status: 200 });
    });

    try {
      const isSafe = await checkDomainDnsSafety('rebind.attacker.internal-test.com');
      expect(isSafe).toBe(false);

      const token = await generateTestToken({ targetHost: 'rebind.attacker.internal-test.com' });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(400);
      expect(await res.text()).toContain('Forbidden Target Host (SSRF Blocked)');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should fail-closed (block) when DoH resolution fails or returns empty answers', async () => {
    const originalFetch = globalThis.fetch;
    // 1. Mock DoH returning empty answers (NXDOMAIN or no A/AAAA)
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 3, // NXDOMAIN
          Answer: []
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('upstream ok', { status: 200 });
    });

    try {
      const isSafeEmpty = await checkDomainDnsSafety('unresolvable-domain-test.com');
      expect(isSafeEmpty).toBe(false);

      const token = await generateTestToken({ targetHost: 'unresolvable-domain-test.com' });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(400);
      expect(await res.text()).toContain('Forbidden Target Host (SSRF Blocked)');
    } finally {
      globalThis.fetch = originalFetch;
    }

    // 2. Mock DoH throwing network error / timeout
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        throw new Error('DoH resolution timeout');
      }
      return new Response('upstream ok', { status: 200 });
    });

    try {
      const isSafeTimeout = await checkDomainDnsSafety('timeout-domain-test.com');
      expect(isSafeTimeout).toBe(false);

      const token = await generateTestToken({ targetHost: 'timeout-domain-test.com' });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(400);
      expect(await res.text()).toContain('Forbidden Target Host (SSRF Blocked)');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should enforce sliding window rate limiting per Token', async () => {
    const testTokenId = 'flood-test-token-' + Date.now();
    for (let i = 0; i < 60; i++) {
      expect(checkTokenRateLimit(testTokenId)).toBe(true);
    }
    // 61st request in the 10s window must fail
    expect(checkTokenRateLimit(testTokenId)).toBe(false);

    const token = await generateTestToken({ tokenId: testTokenId, fault: '429' });
    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
    expect(res.status).toBe(429);
    const data = await res.json() as any;
    expect(data.error.code).toBe('rate_limit_exceeded');
    expect(data.error.policy).toBe('token_sliding_window_limit');
  });

  it('should fallback to stale cache on D1 database connection errors', async () => {
    const token = await generateTestToken({ fault: '429', tokenId: 'stale-fallback-token' });
    // First request populates revocationCache
    const res1 = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
    expect(res1.status).toBe(429);

    // Second request with failing D1 should use stale cache instead of 503
    const failingDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            first: async () => {
              throw new Error('D1 connection timeout');
            },
            run: async () => {
              throw new Error('D1 write timeout');
            }
          })
        })
      } as any
    };

    const res2 = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, failingDbEnv);
    expect(res2.status).toBe(429);
  });

  it('should cap telemetryThrottleCache size to 2000 and evict oldest entries', async () => {
    const mockDbEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: {
        prepare: () => ({
          bind: () => ({
            first: async () => ({ jwtSalt: 0, isRevoked: 0 }),
            run: async () => ({ success: true })
          })
        })
      } as any
    };

    // Generate 2005 distinct tokens and send requests to populate telemetryThrottleCache
    const tokens = await Promise.all(
      Array.from({ length: 2005 }, (_, i) => generateTestToken({ tokenId: `token-evict-${i}`, fault: '429' }))
    );

    for (let i = 0; i < tokens.length; i++) {
      await app.request(`https://gateway.andrewwangdev.com/?token=${tokens[i]}`, {}, mockDbEnv);
    }

    expect(_getTelemetryThrottleCacheSize()).toBeLessThanOrEqual(2000);
    expect(_getTelemetryThrottleCacheSize()).toBe(2000);
  });

  it('should format Host header with brackets for bare IPv6 targets', async () => {
    const originalFetch = globalThis.fetch;
    let capturedHostHeader: string | null = null;
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 0,
          Answer: [{ type: 28, data: '2606:4700:4700::1111' }]
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      capturedHostHeader = req.headers.get('Host');
      return new Response('upstream ok', { status: 200 });
    });

    try {
      const token = await generateTestToken({ targetHost: '2606:4700:4700::1111', fault: 'none' });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(200);
      expect(capturedHostHeader).toBe('[2606:4700:4700::1111]');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should skip payload mutilation when upstream response has compressed content-encoding', async () => {
    const originalFetch = globalThis.fetch;
    const fakeCompressedBytes = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 0,
          Answer: [{ type: 1, data: '93.184.216.34' }]
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(fakeCompressedBytes, {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'Content-Encoding': 'gzip'
        }
      });
    });

    try {
      const token = await generateTestToken({
        targetHost: 'example.com',
        fault: 'latency',
        latency: 0,
        mutilationStrategy: 'Type Poisoning'
      });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(200);
      expect(res.headers.get('x-chaos-mutation-skipped')).toBe('Upstream compressed encoding not decodable');
      expect(res.headers.get('content-encoding')).toBe('gzip');
      const bodyBytes = new Uint8Array(await res.arrayBuffer());
      expect(bodyBytes).toEqual(fakeCompressedBytes);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should allow uncompressed bare public IPv6 targetHost without truncation or SSRF false-positive', async () => {
    const originalFetch = globalThis.fetch;
    const bareIpv6 = '2606:4700:4700:0:0:0:0:1111';
    expect(isSafeTargetHost(bareIpv6)).toBe(true);

    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      return new Response('proxied over ipv6', { status: 200 });
    });

    try {
      const token = await generateTestToken({
        targetHost: bareIpv6,
        fault: 'latency',
        latency: 0
      });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(200);
      expect(await res.text()).toBe('proxied over ipv6');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should not cache transient DoH timeouts or network errors as 60s negative cache', async () => {
    const originalFetch = globalThis.fetch;
    _clearRevocationCache();

    let attempts = 0;
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      attempts++;
      if (attempts === 1) {
        throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
      }
      return new Response(JSON.stringify({
        Status: 0,
        Answer: [{ type: 1, data: '93.184.216.34' }]
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    try {
      const domain = 'transient-flaky-domain.com';
      // Attempt 1: Fails with timeout error -> Fail-closed safe: false, but NOT cached
      const safe1 = await checkDomainDnsSafety(domain);
      expect(safe1).toBe(false);
      expect(_getDnsCacheEntry(domain)).toBeUndefined();

      // Attempt 2: Network recovered -> Immediately resolves to true without waiting 60s
      const safe2 = await checkDomainDnsSafety(domain);
      expect(safe2).toBe(true);
      expect(_getDnsCacheEntry(domain)?.safe).toBe(true);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should strip Set-Cookie and inject CSP/nosniff on proxied responses', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 0,
          Answer: [{ type: 1, data: '93.184.216.34' }]
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      const h = new Headers();
      h.set('Set-Cookie', 'session=malicious; Domain=.andrewwangdev.com; Path=/');
      h.set('Set-Cookie2', 'session2=malicious');
      h.set('Access-Control-Allow-Credentials', 'true');
      return new Response('proxied content', { status: 200, headers: h });
    });

    try {
      const token = await generateTestToken({ targetHost: 'api.example.com', fault: 'latency', latency: 0 });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {
        headers: { 'Origin': 'https://untrusted-third-party.com' }
      }, mockEnv);
      expect(res.status).toBe(200);
      expect(res.headers.get('set-cookie')).toBeNull();
      expect(res.headers.get('set-cookie2')).toBeNull();
      expect(res.headers.get('access-control-allow-credentials')).toBeNull();
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(res.headers.get('content-security-policy')).toBe("sandbox; default-src 'none';");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should handle 204 No Content with null body without throwing TypeError', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({
          Status: 0,
          Answer: [{ type: 1, data: '93.184.216.34' }]
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(null, { status: 204, statusText: 'No Content' });
    });

    try {
      const token = await generateTestToken({ targetHost: 'api.example.com', fault: 'latency', latency: 0, mutilationStrategy: 'Empty Shell' });
      const res = await app.request(`https://gateway.andrewwangdev.com/?token=${token}`, {}, mockEnv);
      expect(res.status).toBe(204);
      expect(res.body).toBeNull();
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should block NAT64 and Teredo IPv6 addresses resolving to private IPv4', () => {
    // NAT64 Well-Known prefix (64:ff9b::/96) mapping private 127.0.0.1
    expect(isPrivateIp('64:ff9b::127.0.0.1')).toBe(true);
    expect(isPrivateIp('64:ff9b::10.0.0.1')).toBe(true);
    expect(isPrivateIp('64:ff9b::192.168.1.1')).toBe(true);
    // NAT64 Local-Use prefix (64:ff9b:1::/48)
    expect(isPrivateIp('64:ff9b:1::1')).toBe(true);
    // Public IPv4 mapped via NAT64
    expect(isPrivateIp('64:ff9b::1.1.1.1')).toBe(false);

    // Teredo prefix (2001::/32) with inverted private IPv4 127.0.0.1 (0x7f000001 ^ 0xffffffff = 0x80ffffff)
    // 0x80ff = 33023, 0xffff = 65535
    expect(isPrivateIp('2001:0:4136:e378:8000:63bf:80ff:ffff')).toBe(true);
  });

  it('should fail closed when DoH returns Status: 2 (SERVFAIL) on AAAA', async () => {
    const originalFetch = globalThis.fetch;
    _clearRevocationCache();

    globalThis.fetch = vi.fn().mockImplementation(async (req: any) => {
      const urlStr = typeof req === 'string' ? req : req.url;
      if (urlStr.includes('type=AAAA')) {
        // AAAA returns SERVFAIL (Status: 2)
        return new Response(JSON.stringify({
          Status: 2
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({
        Status: 0,
        Answer: [{ type: 1, data: '93.184.216.34' }]
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    try {
      const domain = 'servfail-test-domain.com';
      const safe = await checkDomainDnsSafety(domain);
      expect(safe).toBe(false);
      // Ensure it was NOT cached as safe
      expect(_getDnsCacheEntry(domain)?.safe).toBeUndefined();
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('should bracket bare IPv6 targetHost in early-exit fault telemetry', async () => {
    let loggedTarget: string | null = null;
    const testDb = {
      prepare: (sql: string) => ({
        bind: (...args: any[]) => {
          if (sql.includes('INSERT INTO ChaosLog')) {
            loggedTarget = args[2];
          }
          return {
            first: async () => ({ jwtSalt: 0, isRevoked: 0 }),
            run: async () => ({ success: true })
          };
        }
      })
    };

    const token = await generateTestToken({
      targetHost: '2606:4700:4700::1111',
      fault: '502'
    });

    const res = await app.request('https://gateway.andrewwangdev.com/v1/api', {
      headers: {
        'X-Chaos-Token': token
      }
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: testDb as any
    });
    expect(res.status).toBe(502);
    expect(loggedTarget).toBe('https://[2606:4700:4700::1111]/v1/api');
  });

  it('should NOT bracket host:port targetHost in early-exit fault telemetry', async () => {
    let loggedTarget: string | null = null;
    const testDb = {
      prepare: (sql: string) => ({
        bind: (...args: any[]) => {
          if (sql.includes('INSERT INTO ChaosLog')) {
            loggedTarget = args[2];
          }
          return {
            first: async () => ({ jwtSalt: 0, isRevoked: 0 }),
            run: async () => ({ success: true })
          };
        }
      })
    };

    const token = await generateTestToken({
      targetHost: '1.1.1.1:8443',
      fault: '502'
    });

    const res = await app.request('https://gateway.andrewwangdev.com/v1/api', {
      headers: {
        'X-Chaos-Token': token
      }
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: testDb as any
    });
    expect(res.status).toBe(502);
    expect(loggedTarget).toBe('https://1.1.1.1:8443/v1/api');
  });

  it('returns "unknown" instead of "0,0" for unmapped ingress colos and resolves expanded PoPs like TPE', async () => {
    const testDb = {
      prepare: () => ({
        bind: () => ({
          first: async () => ({ jwtSalt: 0, isRevoked: 0 }),
          run: async () => ({ success: true })
        })
      })
    };

    const token = await generateTestToken({
      targetHost: '1.1.1.1',
      fault: '502'
    });

    const unknownRes = await app.request('https://gateway.andrewwangdev.com/v1/api', {
      headers: {
        'X-Chaos-Token': token,
        'cf-ray': '1234567890abcdef-ZZZ'
      }
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: testDb as any
    });
    expect(unknownRes.status).toBe(502);
    expect(unknownRes.headers.get('x-panic-w1')).toBe('unknown');

    const tpeRes = await app.request('https://gateway.andrewwangdev.com/v1/api', {
      headers: {
        'X-Chaos-Token': token,
        'cf-ray': '1234567890abcdef-TPE'
      }
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: testDb as any
    });
    expect(tpeRes.status).toBe(502);
    expect(tpeRes.headers.get('x-panic-w1')).toBe('121.5654,25.033');
  });

  it('resolves default DoH and test upstream deterministically without hitting external networks', async () => {
    const token = await generateTestToken({
      targetHost: 'jsonplaceholder.typicode.com',
      fault: 'latency',
      latency: 0,
      jitter: 0,
    });
    const res = await app.request('https://gateway.andrewwangdev.com/todos/1', {
      headers: { 'X-Chaos-Token': token },
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: defaultMockDb as any,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(globalThis.fetch).toHaveBeenCalled();

    // Unmocked external URLs must fail fast instead of calling the live internet
    await expect(globalThis.fetch('https://unmocked.example.org/probe')).rejects.toThrow(
      'Unexpected external fetch in unit test: https://unmocked.example.org/probe',
    );
  });

  it('derives ChaosLog tokenHint from the authenticated query token rather than an unrelated Authorization Bearer header', async () => {
    const insertCalls: Array<{ sql: string; args: unknown[] }> = [];
    const db = {
      prepare: (sql: string) => ({
        bind: (...args: unknown[]) => ({
          first: async () => ({ jwtSalt: 0, githubId: 1001, isRevoked: 0 }),
          run: async () => {
            if (sql.includes('INSERT INTO ChaosLog')) {
              insertCalls.push({ sql, args });
            }
            return { success: true };
          }
        })
      })
    };

    const queryToken = await generateTestToken({
      tokenId: `tok-hint-${Date.now()}`,
      targetHost: '1.1.1.1',
      fault: '502',
    });
    const upstreamBearer = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1cHN0cmVhbSJ9.upstreamZZZZ';

    const res = await app.request(`https://gateway.andrewwangdev.com/?token=${encodeURIComponent(queryToken)}`, {
      headers: {
        Authorization: `Bearer ${upstreamBearer}`,
      }
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: db as any,
    });
    expect(res.status).toBe(502);
    await new Promise((r) => setTimeout(r, 10));
    expect(insertCalls.length).toBe(1);
    const tokenHint = insertCalls[0].args[7];
    expect(tokenHint).toBe(`eyJhbGci...${queryToken.slice(-4)}`);
    expect(tokenHint).not.toBe(`eyJhbGci...${upstreamBearer.slice(-4)}`);
  });

  it('falls back to legacy 5-column ChaosLog INSERT only on missing-column schema errors, not arbitrary D1 errors', async () => {
    const runWithError = async (errorMessage: string) => {
      const executedSql: string[] = [];
      const db = {
        prepare: (sql: string) => ({
          bind: (..._args: unknown[]) => ({
            first: async () => ({ jwtSalt: 0, githubId: 1001, isRevoked: 0 }),
            run: async () => {
              if (sql.includes('INSERT INTO ChaosLog')) {
                executedSql.push(sql);
                if (sql.includes('rayId')) {
                  throw new Error(errorMessage);
                }
              }
              return { success: true };
            }
          })
        })
      };
      const token = await generateTestToken({
        tokenId: `tok-err-${Math.random().toString(36).slice(2)}`,
        targetHost: '1.1.1.1',
        fault: '502',
      });
      const res = await app.request('https://gateway.andrewwangdev.com/', {
        headers: { 'X-Chaos-Token': token }
      }, {
        CHAOS_JWT_SECRET: TEST_SECRET,
        DB: db as any,
      });
      expect(res.status).toBe(502);
      await new Promise((r) => setTimeout(r, 20));
      return executedSql;
    };

    const busySql = await runWithError('D1_ERROR: SQLITE_BUSY: database is locked');
    expect(busySql).toHaveLength(1);

    const missingColSql = await runWithError('D1_ERROR: table ChaosLog has no column named rayId');
    expect(missingColSql).toHaveLength(2);
    expect(missingColSql[1]).toContain('(id, userId, targetUrl, injectedFault, executedAt)');
  });

  it('sets X-Chaos-Mutation-Skipped on HEAD and 204 null-body responses when payload mutation is configured', async () => {
    vi.mocked(globalThis.fetch).mockImplementation(async (input: any) => {
      const reqUrl = typeof input === 'string' ? input : input?.url || '';
      if (reqUrl.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/dns-json' }
        });
      }
      if (reqUrl.includes('/no-content')) {
        return new Response(null, { status: 204 });
      }
      return new Response(null, { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    const token = await generateTestToken({
      tokenId: `tok-nullbody-${Date.now()}`,
      targetHost: 'example.com',
      fault: 'latency',
      latency: 0,
      jitter: 0,
      mutilationStrategy: 'Empty Shell',
    });

    const headRes = await app.request('https://gateway.andrewwangdev.com/items', {
      method: 'HEAD',
      headers: { 'X-Chaos-Token': token }
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: defaultMockDb as any,
    });
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get('X-Chaos-Mutilated')).toBeNull();
    expect(headRes.headers.get('X-Chaos-Mutation-Skipped')).toBe('Null-body response cannot be mutated');

    const noContentRes = await app.request('https://gateway.andrewwangdev.com/no-content', {
      method: 'GET',
      headers: { 'X-Chaos-Token': token }
    }, {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: defaultMockDb as any,
    });
    expect(noContentRes.status).toBe(204);
    expect(noContentRes.headers.get('X-Chaos-Mutilated')).toBeNull();
    expect(noContentRes.headers.get('X-Chaos-Mutation-Skipped')).toBe('Null-body response cannot be mutated');
  });

  it('blocks self-hosted ingress hostname, Host header, and configured self-domain aliases from becoming forwarding targets', async () => {
    const outboundTargets: string[] = [];
    vi.mocked(globalThis.fetch).mockImplementation(async (input: any) => {
      const urlStr = typeof input === 'string' ? input : input?.url || '';
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/dns-json' }
        });
      }
      outboundTargets.push(urlStr);
      return new Response('ok', { status: 200 });
    });

    const selfHostedEnv = {
      CHAOS_JWT_SECRET: TEST_SECRET,
      DB: defaultMockDb as any,
      GATEWAY_SELF_HOSTS: 'edge-alias.selfhosted.example, backup-gw.selfhosted.example.',
      DATA_PLANE_URL: 'https://primary-gw.selfhosted.example:8443',
      CONTROL_PLANE_URL: 'https://cp.selfhosted.example',
    };

    const blockedTargets = [
      'gateway.andrewwangdev.com',
      'gateway.panic.design',
      'ingress.selfhosted.example',
      'host-header.selfhosted.example',
      'edge-alias.selfhosted.example',
      'backup-gw.selfhosted.example',
      'primary-gw.selfhosted.example:8443',
      'cp.selfhosted.example',
    ];

    for (const target of blockedTargets) {
      const token = await generateTestToken({
        tokenId: `tok-self-${target}-${Math.random().toString(36).slice(2)}`,
        targetHost: target,
        fault: 'latency',
        latency: 0,
        jitter: 0,
      });

      const res = await app.request('https://ingress.selfhosted.example/api/ping', {
        method: 'GET',
        headers: {
          Host: 'host-header.selfhosted.example',
          'X-Chaos-Token': token,
        }
      }, selfHostedEnv);

      expect(res.status).toBe(400);
      expect(await res.text()).toBe('Panic Gateway: Forbidden Target Host (SSRF Blocked)');
    }

    // No blocked self-host should ever reach outbound fetch
    expect(outboundTargets).toEqual([]);

    // Direct helper verification: buildValidatedUpstreamUrl rejects configured self hosts
    const collectedSelf = collectGatewaySelfHosts(
      new URL('https://ingress.selfhosted.example/v1'),
      selfHostedEnv,
      'host-header.selfhosted.example'
    );
    expect(isSafeTargetHost('edge-alias.selfhosted.example', collectedSelf)).toBe(false);
    const aliasParsed = parseTargetHost('edge-alias.selfhosted.example');
    expect(aliasParsed).not.toBeNull();
    expect(
      buildValidatedUpstreamUrl(aliasParsed!, new URL('https://ingress.selfhosted.example/v1'), collectedSelf)
    ).toBeNull();
  });

  it('preserves special valid paths (including leading //) without altering validated target host and strips token query parameter', async () => {
    const capturedOutboundUrls: string[] = [];
    vi.mocked(globalThis.fetch).mockImplementation(async (input: any) => {
      const urlStr = typeof input === 'string' ? input : input?.url || '';
      if (urlStr.includes('cloudflare-dns.com/dns-query')) {
        return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/dns-json' }
        });
      }
      capturedOutboundUrls.push(urlStr);
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    });

    const token = await generateTestToken({
      tokenId: `tok-path-${Date.now()}`,
      targetHost: 'api.example.com',
      fault: 'latency',
      latency: 0,
      jitter: 0,
    });

    // Request with protocol-relative-like path `//v1/items` and query params including `token`
    const apiParsed = parseTargetHost('api.example.com');
    expect(apiParsed).not.toBeNull();
    const built = buildValidatedUpstreamUrl(
      apiParsed!,
      new URL(`https://gw.selfhosted.example//v1/items?token=${encodeURIComponent(token)}&page=2`),
      ['gw.selfhosted.example']
    );
    expect(built).not.toBeNull();
    expect(built!.hostname).toBe('api.example.com');
    expect(built!.pathname).toBe('//v1/items');
    expect(built!.searchParams.get('token')).toBeNull();
    expect(built!.searchParams.get('page')).toBe('2');

    // End-to-end live Hono request capturing exact outbound URL passed to fetch
    const res = await app.request(
      `https://gw.selfhosted.example//v1/items?token=${encodeURIComponent(token)}&page=2`,
      { method: 'GET' },
      {
        CHAOS_JWT_SECRET: TEST_SECRET,
        DB: defaultMockDb as any,
      }
    );
    expect(res.status).toBe(200);
    expect(capturedOutboundUrls).toHaveLength(1);
    const actualOut = new URL(capturedOutboundUrls[0]);
    expect(actualOut.protocol).toBe('https:');
    expect(actualOut.hostname).toBe('api.example.com');
    expect(actualOut.pathname).toBe('//v1/items');
    expect(actualOut.searchParams.get('token')).toBeNull();
    expect(actualOut.searchParams.get('page')).toBe('2');
  });
});
