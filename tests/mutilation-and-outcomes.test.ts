import { describe, it, expect, vi, afterEach } from 'vitest';
import { SignJWT } from 'jose';
import app, { _clearRevocationCache } from '../src/index';
import {
  applyTypePoisoning,
  applyUnexpectedEof,
  resolveExecutedFault,
  stripReservedDiagnosticHeaders
} from '../src/mutilation';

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

describe('Response Mutilation, Diagnostic Header Hygiene & 6-Tier Executed Fault Resolution', () => {
  const origFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = origFetch;
    _clearRevocationCache();
  });

  it('applyTypePoisoning handles objects, arrays, root primitives, special JSON keys, non-JSON, no-op JSON, and depth limits', () => {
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

    // 8. Special JSON property names (__proto__, constructor, toString) must remain own keys without prototype mutation
    const specialRaw = '{"__proto__":{"count":1,"ok":true},"constructor":42,"toString":false}';
    const specialRes = applyTypePoisoning(specialRaw);
    expect(specialRes.mutated).toBe(true);
    expect(specialRes.body).toContain('"__proto__"');
    expect(specialRes.body).toContain('"count": "1_Poisoned"');
    expect(specialRes.body).toContain('"ok": "true"');
    expect(specialRes.body).toContain('"constructor": "42_Poisoned"');
    expect(specialRes.body).toContain('"toString": "false"');
    const reparsed = JSON.parse(specialRes.body);
    expect(Object.prototype.hasOwnProperty.call(reparsed, '__proto__')).toBe(true);
    expect(Object.getOwnPropertyDescriptor(reparsed, '__proto__')?.value).toEqual({
      count: '1_Poisoned',
      ok: 'true'
    });
    expect(({} as Record<string, unknown>).count).toBeUndefined();
  });

  it('applyUnexpectedEof skips empty response bodies and truncates non-empty bodies', () => {
    const emptyRes = applyUnexpectedEof('');
    expect(emptyRes.mutated).toBe(false);
    expect(emptyRes.body).toBe('');
    expect(emptyRes.skipReason).toContain('empty');

    const nonEmptyRes = applyUnexpectedEof('{"hello":"world"}');
    expect(nonEmptyRes.mutated).toBe(true);
    expect(nonEmptyRes.body).toContain('ERR_TCP_RESET: CONNECTION_DROPPED_BY_PEER');
  });

  it('stripReservedDiagnosticHeaders removes all upstream x-panic-* and x-chaos-* headers while preserving unrelated headers', () => {
    const h = new Headers({
      'Content-Type': 'application/json',
      'X-Custom-Origin': 'keep-me',
      'X-Chaos-Mutilated': 'Type Poisoning',
      'X-Chaos-Executed-Fault': 'DROP_444',
      'X-Chaos-Reason': 'Forged',
      'X-Chaos-Client-Context': 'Forged',
      'X-Chaos-Mutation-Skipped': 'Forged',
      'x-panic-colo': 'FAKE',
      'x-panic-t2': '9999'
    });
    stripReservedDiagnosticHeaders(h);
    expect(h.get('Content-Type')).toBe('application/json');
    expect(h.get('X-Custom-Origin')).toBe('keep-me');
    expect(h.get('X-Chaos-Mutilated')).toBeNull();
    expect(h.get('X-Chaos-Executed-Fault')).toBeNull();
    expect(h.get('X-Chaos-Reason')).toBeNull();
    expect(h.get('X-Chaos-Client-Context')).toBeNull();
    expect(h.get('X-Chaos-Mutation-Skipped')).toBeNull();
    expect(h.get('x-panic-colo')).toBeNull();
    expect(h.get('x-panic-t2')).toBeNull();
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

  it('end-to-end gateway preserves WEB_DASHBOARD/AGENT_API/legacy source and records accurate execution outcomes & X-Chaos-Executed-Fault', async () => {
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
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('PASSTHROUGH_UPSTREAM_ERROR');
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
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('UPSTREAM_ERROR');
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
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('latency');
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
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('MUTATION:Type Poisoning');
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
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('NO_FAULT_TRIGGERED');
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
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('DROP_444');
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'DROP_444',
        source: 'AGENT_API',
        statusCode: 444,
        latencyMs: 0
      }));
    }

    // 7. Unexpected EOF on empty body -> skipped (NO X-Chaos-Mutilated), X-Chaos-Executed-Fault=NO_FAULT_TRIGGERED
    {
      const { db, insertedLogs } = createCapturingDb();
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response('', { status: 200, headers: { 'content-type': 'text/plain' } })
      ) as unknown as typeof fetch;
      const tok = await mintToken({ fault: 'latency', latency: 0, mutilationStrategy: 'Unexpected EOF', source: 'WEB_DASHBOARD' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/empty',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(200);
      expect(res.headers.get('X-Chaos-Mutilated')).toBeNull();
      expect(res.headers.get('X-Chaos-Mutation-Skipped')).toContain('empty');
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('NO_FAULT_TRIGGERED');
      expect(await res.text()).toBe('');
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'NO_FAULT_TRIGGERED',
        latencyMs: 0
      }));
    }

    // 8. Upstream spoofing reserved x-panic-* / X-Chaos-* headers must be stripped and never pollute Gateway results
    {
      const { db, insertedLogs } = createCapturingDb();
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: 'plain' }), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'X-Chaos-Mutilated': 'Empty Shell',
            'X-Chaos-Executed-Fault': 'DROP_444',
            'X-Chaos-Reason': 'Forged Fail-Open',
            'X-Chaos-Client-Context': 'Forged Context',
            'x-panic-colo': 'FAKE_COLO',
            'x-panic-t2': '99999'
          }
        })
      ) as unknown as typeof fetch;
      const tok = await mintToken({ fault: 'latency', latency: 0, mutilationStrategy: 'None', source: 'WEB_DASHBOARD' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/spoof',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(200);
      expect(res.headers.get('X-Chaos-Mutilated')).toBeNull();
      expect(res.headers.get('X-Chaos-Reason')).toBeNull();
      expect(res.headers.get('X-Chaos-Client-Context')).toBeNull();
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('NO_FAULT_TRIGGERED');
      expect(res.headers.get('x-panic-colo')).not.toBe('FAKE_COLO');
      expect(res.headers.get('x-panic-t2')).toBe('0');
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: 'NO_FAULT_TRIGGERED'
      }));
    }

    // 9. Synthetic short-circuit faults emit matching X-Chaos-Executed-Fault headers
    for (const synthetic of ['502', '429', '444'] as const) {
      const { db, insertedLogs } = createCapturingDb();
      const tok = await mintToken({ fault: synthetic, source: 'AGENT_API' });
      const res = await app.request(
        `https://gateway.andrewwangdev.com/synth-${synthetic}`,
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(Number(synthetic));
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe(synthetic);
      expect(insertedLogs[0]).toEqual(expect.objectContaining({
        injectedFault: synthetic
      }));
    }

    // 10. Gateway internal processing exception after fetch() succeeds must return 500 and NOT log UPSTREAM_ERROR
    {
      const { db, insertedLogs } = createCapturingDb();
      const brokenStream = new ReadableStream({
        pull() {
          throw new Error('simulated internal reader failure');
        }
      });
      globalThis.fetch = vi.fn().mockResolvedValueOnce(
        new Response(brokenStream, { status: 200, headers: { 'content-type': 'application/json' } })
      ) as unknown as typeof fetch;
      const tok = await mintToken({ fault: 'latency', latency: 0, mutilationStrategy: 'Type Poisoning', source: 'WEB_DASHBOARD' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/internal-err',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(500);
      expect(await res.text()).toContain('Internal Proxy Error');
      expect(insertedLogs).toHaveLength(0);
    }

    // 11. Fail-Open passthrough internal error after fetch() succeeds must also return 500, NOT PASSTHROUGH_UPSTREAM_ERROR
    {
      const { db, insertedLogs } = createCapturingDb();
      // Return a malformed Response-like object whose headers cloning throws inside Gateway processing
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        status: 200,
        statusText: 'OK',
        body: null,
        get headers() {
          throw new Error('simulated internal header processing error');
        }
      }) as unknown as typeof fetch;
      const tok = await mintToken({ scope: 'Bots Only', fault: 'latency', latency: 0, source: 'WEB_DASHBOARD' });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/internal-failopen-err',
        { headers: { 'X-Chaos-Token': tok, 'User-Agent': 'Mozilla/5.0 Chrome/120' } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(500);
      expect(await res.text()).toContain('Internal Proxy Error');
      expect(insertedLogs).toHaveLength(0);
    }

    // 12. Uppercase bracketed IPv6 targetHost with port passes host extraction and DNS safety cleanly
    {
      const { db } = createCapturingDb();
      let capturedUrl = '';
      globalThis.fetch = vi.fn().mockImplementationOnce(async (input: RequestInfo | URL) => {
        capturedUrl = input instanceof Request ? input.url : String(input);
        return new Response('ok', { status: 200 });
      }) as unknown as typeof fetch;
      const tok = await mintToken({
        targetHost: '[2606:4700:4700::ABCD]:8443',
        fault: 'latency',
        latency: 0,
        source: 'WEB_DASHBOARD'
      });
      const res = await app.request(
        'https://gateway.andrewwangdev.com/v6-upper',
        { headers: { 'X-Chaos-Token': tok } },
        { CHAOS_JWT_SECRET: TEST_SECRET, DB: db as any }
      );
      expect(res.status).toBe(200);
      expect(capturedUrl).toContain('[2606:4700:4700::abcd]:8443');
      expect(res.headers.get('X-Chaos-Executed-Fault')).toBe('NO_FAULT_TRIGGERED');
    }
  });
});
