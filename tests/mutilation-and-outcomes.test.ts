import { describe, it, expect, vi, afterEach } from 'vitest';
import { SignJWT } from 'jose';
import app, { _clearRevocationCache } from '../src/index';
import { applyTypePoisoning, resolveExecutedFault } from '../src/mutilation';

const TEST_SECRET = 'mock-test-secret-for-vitest-suite-only-hs256-signature-key-256bit';

async function mintToken(claims: Record<string, unknown>) {
  const secret = new TextEncoder().encode(TEST_SECRET);
  return new SignJWT({
    tokenId: `tok_${Math.random().toString(36).slice(2)}`,
    targetHost: '1.1.1.1',
    scope: 'Global',
    fault: 'latency',
    latency: 0,
    jitter: 0,
    distribution: 'Uniform',
    packetLoss: 0,
    mutilationStrategy: 'None',
    userId: 'user_test_outcomes',
    issuedWithSalt: 0,
    ...claims
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(secret);
}

function createCapturingDb() {
  const insertedLogs: Array<{ injectedFault: string; source: string; statusCode: number; latencyMs: number }> = [];
  const db = {
    prepare: (sql: string) => ({
      bind: (...args: unknown[]) => ({
        first: async () => ({ jwtSalt: 0, isRevoked: 0 }),
        run: async () => {
          if (sql.includes('INSERT INTO ChaosLog')) {
            insertedLogs.push({
              injectedFault: String(args[3]),
              source: String(args[5]),
              statusCode: Number(args[9]),
              latencyMs: Number(args[10])
            });
          }
          return { success: true };
        }
      })
    })
  };
  return { db, insertedLogs };
}

describe('Type Poisoning & 6-Tier Executed Fault Resolution (PD-003, PD-004, PD-005, PD-006a)', () => {
  const origFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = origFetch;
    _clearRevocationCache();
  });

  it('applyTypePoisoning handles objects, arrays, root primitives, non-JSON, no-op JSON, and depth limits (PD-004)', () => {
    // 1. Nested object
    const objRes = applyTypePoisoning(JSON.stringify({ count: 42, active: true, label: 'ok' }));
    expect(objRes.mutated).toBe(true);
    expect(JSON.parse(objRes.body)).toEqual({ count: '42_Poisoned', active: 'true', label: 'ok' });

    // 2. Array with direct primitives & nested object
    const arrRes = applyTypePoisoning(JSON.stringify([1, false, 'keep', { n: 7 }]));
    expect(arrRes.mutated).toBe(true);
    expect(JSON.parse(arrRes.body)).toEqual(['1_Poisoned', 'false', 'keep', { n: '7_Poisoned' }]);

    // 3. Root numeric primitive
    const rootNum = applyTypePoisoning('123');
    expect(rootNum.mutated).toBe(true);
    expect(JSON.parse(rootNum.body)).toBe('123_Poisoned');

    // 4. Root boolean primitive
    const rootBool = applyTypePoisoning('false');
    expect(rootBool.mutated).toBe(true);
    expect(JSON.parse(rootBool.body)).toBe('false');

    // 5. Valid JSON with zero poisonable values -> mutated=false
    for (const unchanged of ['{"msg":"hello"}', '{}', '[]', '"text"', 'null']) {
      const noOp = applyTypePoisoning(unchanged);
      expect(noOp.mutated).toBe(false);
      expect(noOp.body).toBe(unchanged);
      expect(noOp.skipReason).toContain('No numeric or boolean');
    }

    // 6. Invalid JSON / HTML -> mutated=false
    const html = '<html><body>hello</body></html>';
    const htmlRes = applyTypePoisoning(html);
    expect(htmlRes.mutated).toBe(false);
    expect(htmlRes.body).toBe(html);
    expect(htmlRes.skipReason).toContain('not valid JSON');

    // 7. Excessive nesting depth -> mutated=false
    let deep = '1';
    for (let i = 0; i < 70; i++) deep = `[${deep}]`;
    const deepRes = applyTypePoisoning(deep, 64);
    expect(deepRes.mutated).toBe(false);
    expect(deepRes.skipReason).toContain('depth');
  });

  it('resolveExecutedFault enforces strict 6-tier precedence across compound outcomes', () => {
    expect(resolveExecutedFault({ failOpenMode: true, upstreamFailed: true, latencyAdded: 500 })).toBe('PASSTHROUGH_UPSTREAM_ERROR');
    expect(resolveExecutedFault({ failOpenMode: true, upstreamFailed: false, latencyAdded: 0 })).toBe('PASSTHROUGH');
    expect(resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, syntheticFault: 'DROP_444', latencyAdded: 0 })).toBe('DROP_444');
    expect(resolveExecutedFault({ failOpenMode: false, upstreamFailed: true, appliedMutilation: 'Type Poisoning', latencyAdded: 300 })).toBe('UPSTREAM_ERROR');
    expect(resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, appliedMutilation: 'Type Poisoning', latencyAdded: 300 })).toBe('MUTATION:Type Poisoning');
    expect(resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, appliedMutilation: null, latencyAdded: 300 })).toBe('latency');
    expect(resolveExecutedFault({ failOpenMode: false, upstreamFailed: false, appliedMutilation: null, latencyAdded: 0 })).toBe('NO_FAULT_TRIGGERED');
  });

  it('end-to-end gateway preserves WEB_DASHBOARD/AGENT_API/legacy source and records accurate execution outcomes (PD-003..PD-006a)', async () => {
    // 1. Fail-Open scope mismatch + upstream fetch error -> PASSTHROUGH_UPSTREAM_ERROR + X-Chaos-Reason/Context
    {
      const { db, insertedLogs } = createCapturingDb();
      globalThis.fetch = vi.fn().mockRejectedValueOnce(new Error('upstream connection reset')) as unknown as typeof fetch;
      const tok = await mintToken({ scope: 'Bots Only', fault: 'latency', latency: 50, source: 'WEB_DASHBOARD' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/test',
        { headers: { 'X-Chaos-Token': tok, 'User-Agent': 'Mozilla/5.0 Chrome/120' } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(502);
      expect(res.headers.get('X-Chaos-Reason')).toContain('Policy Scope Mismatch');
      expect(res.headers.get('X-Chaos-Client-Context')).toBeTruthy();
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'PASSTHROUGH_UPSTREAM_ERROR',
        source: 'WEB_DASHBOARD',
        statusCode: 502,
        latencyMs: 0
      }));
    }

    // 2. Active policy + delay + upstream error -> UPSTREAM_ERROR (with latencyMs recorded)
    {
      const { db, insertedLogs } = createCapturingDb();
      globalThis.fetch = vi.fn().mockRejectedValueOnce(new Error('upstream refused')) as unknown as typeof fetch;
      const tok = await mintToken({ fault: 'latency', latency: 15, source: 'AGENT_API' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/test',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(502);
      expect(res.headers.get('X-Chaos-Reason')).toBeNull();
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'UPSTREAM_ERROR',
        source: 'AGENT_API',
        latencyMs: 15
      }));
    }

    // 3. Type Poisoning on HTML + latency=10 -> skipped (NO X-Chaos-Mutilated), falls back to injectedFault='latency'
    {
      const { db, insertedLogs } = createCapturingDb();
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response('<html>not json</html>', { status: 200, headers: { 'content-type': 'text/html' } })
      ) as unknown as typeof fetch;
      const tok = await mintToken({ fault: 'latency', latency: 10, mutilationStrategy: 'Type Poisoning' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/html',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(200);
      expect(res.headers.get('X-Chaos-Mutilated')).toBeNull();
      expect(res.headers.get('X-Chaos-Mutation-Skipped')).toContain('not valid JSON');
      expect(await res.text()).toBe('<html>not json</html>');
      // Legacy token omitting source falls back to DIRECT_DATA_PLANE
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'latency',
        source: 'DIRECT_DATA_PLANE',
        latencyMs: 10
      }));
    }

    // 4. Type Poisoning on JSON array [1, true] + latency=15 -> X-Chaos-Mutilated set, MUTATION:Type Poisoning + latencyMs=15
    {
      const { db, insertedLogs } = createCapturingDb();
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify([1, true]), { status: 200, headers: { 'content-type': 'application/json' } })
      ) as unknown as typeof fetch;
      const tok = await mintToken({ fault: 'latency', latency: 15, mutilationStrategy: 'Type Poisoning', source: 'WEB_DASHBOARD' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/arr',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(200);
      expect(res.headers.get('X-Chaos-Mutilated')).toBe('Type Poisoning');
      expect(JSON.parse(await res.text())).toEqual(['1_Poisoned', 'true']);
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'MUTATION:Type Poisoning',
        source: 'WEB_DASHBOARD',
        latencyMs: 15
      }));
    }

    // 5. Active policy with 0ms latency & skipped Type Poisoning -> NO_FAULT_TRIGGERED
    {
      const { db, insertedLogs } = createCapturingDb();
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ msg: 'string only' }), { status: 200, headers: { 'content-type': 'application/json' } })
      ) as unknown as typeof fetch;
      const tok = await mintToken({ fault: 'latency', latency: 0, mutilationStrategy: 'Type Poisoning', source: 'WEB_DASHBOARD' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/noop',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(200);
      expect(res.headers.get('X-Chaos-Mutilated')).toBeNull();
      expect(res.headers.get('X-Chaos-Mutation-Skipped')).toContain('No numeric or boolean');
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'NO_FAULT_TRIGGERED',
        latencyMs: 0
      }));
    }

    // 6. Probabilistic packet loss hit (100%) -> DROP_444
    {
      const { db, insertedLogs } = createCapturingDb();
      const tok = await mintToken({ fault: 'latency', latency: 100, packetLoss: 100, source: 'AGENT_API' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/drop',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(444);
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'DROP_444',
        source: 'AGENT_API',
        statusCode: 444,
        latencyMs: 0
      }));
    }
  });
});
