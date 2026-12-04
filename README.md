<div align="center">
  <h1>Panic Design Gateway</h1>
  <p><strong>Independent edge execution for controlled HTTP chaos experiments.</strong></p>
  <p>Verify the policy. Inject the fault. Record the outcome.</p>
  <p><a href="https://panic.andrewwangdev.com"><strong>Live console</strong></a> · <a href="https://github.com/AndrewWangDev/Panic_Design">Control plane</a> · <a href="#quick-start">Quick start</a> · <a href="#self-hosting">Self-hosting</a> · <a href="README_zh.md">简体中文</a></p>
  <a href="https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/workflows/ci.yml"><img alt="Gateway CI" src="https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/workflows/ci.yml/badge.svg?branch=main" /></a>
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" /></a>
  <img alt="Hono / Workers" src="https://img.shields.io/badge/runtime-Hono_%2F_Workers-65bca2?style=flat-square" />
</div>

![Panic Design Gateway request flow](docs/readme/request-flow.svg)

The gateway is the independent data plane of [Panic Design](https://github.com/AndrewWangDev/Panic_Design). Built with Hono on Cloudflare Workers, it verifies expiring origin-scoped chaos JWTs, validates destinations and revocation state, evaluates the policy and injects a fault or proxies the request. Audit events are persisted asynchronously. No fault-injection agent or SDK is required in the authorized origin.

## Execution capabilities

| Policy | Behavior |
| :--- | :--- |
| `502`, `504`, `429`, `444` | Synthetic HTTP failures |
| `latency` | Configured delay and Uniform, Normal or Spikes jitter |
| `packetLoss` | Per-eligible-request probability of an empty HTTP 444 in latency mode |
| Response mutation | Empty Shell, Unexpected EOF text truncation or Type Poisoning; compressed or oversized bodies can bypass mutation |
| Scope evaluation | Global or supported request metadata; unmatched scope bypasses injection, not authorization |

**Observable Packet Loss Emulation.** In latency mode, `packetLoss` sets the probability per eligible HTTP request. A hit stops upstream forwarding and returns an empty HTTP 444. Direct `fault="444"` does the same for every eligible request. The explicit response lets clients distinguish injected loss from a timeout or missing response. Confirm injection by matching HTTP 444 to the gateway audit event.

## Quick start

1. Mint a short-lived token for an authorized public origin through the [control plane](https://panic.andrewwangdev.com), MCP or REST.
2. Set `PANIC_TOKEN` securely to the issued JWT. Send selected read-only test traffic via the dedicated header:

```bash
curl -i -H "X-Chaos-Token: $PANIC_TOKEN" \
  "https://gateway.andrewwangdev.com/health"
```

3. Inspect the actual response and correlated audit event. Revoke the experiment token through the control plane when finished. Use a path available on your authorized origin and keep credentials out of public logs.

## Read the telemetry

| Signal | Interpretation |
| :--- | :--- |
| `x-panic-colo` | Actual reported ingress edge location code |
| `x-panic-w1` | Ingress PoP coordinates, or `unknown` |
| `x-panic-w3` | Target coordinates embedded in the token, or an unset sentinel; the control plane can resolve them using offline DB-IP data |
| `x-panic-t2` | Computed policy injection delay |
| `x-panic-t3` | Time around upstream `fetch()`, not full body-transfer duration |
| `401` | Missing, invalid, expired or revoked token |
| `503` | Revocation state unavailable without an acceptable cache entry |

Correlate `tokenId`, `rayId`, `executedAt` and `statusCode`. Gateway logs inherit the token mint source. Both loss modes report `statusCode=444`. Sampled loss records `injectedFault="latency"` and direct 444 records `injectedFault="444"`. The control plane's LGPA visualization is modeled topology, not a record of physical Anycast routing.

## Self-hosting

Requires Node.js 22.12+, Cloudflare Workers, D1, and a configured [Panic Design control plane](https://github.com/AndrewWangDev/Panic_Design).

```bash
git clone https://github.com/AndrewWangDev/Panic_Design_Gateway.git
cd Panic_Design_Gateway
npm ci
cp wrangler.example.toml wrangler.toml
```

Bind the same D1 database used by the control plane, and apply the applicable schema migrations:

```toml
[[d1_databases]]
binding = "DB"
database_name = "panic_design"
database_id = "<your-d1-database-id>"
```

Configure the dedicated `CHAOS_JWT_SECRET` to match the control plane. Use `.dev.vars` for local development, and Wrangler for production secrets:

```bash
npx wrangler secret put CHAOS_JWT_SECRET
npm run dev       # after local configuration
npm run deploy    # production deployment
```

Review optional custom domains and the retention schedule in [`wrangler.example.toml`](wrangler.example.toml). The sample Cron is `17 3 * * *` UTC.

## Security and operational boundaries

- HS256 signature and expiry validation; missing signing-key configuration fails closed.
- D1-backed revocation with a nominal 5-second isolate-local cache. Only on D1 read failure may previously cached state younger than 60 seconds be used; not a global revocation SLA.
- Destination and DNS checks before forwarding. Workers `fetch()` does not expose socket-level IP pinning.
- Chaos credentials are stripped before forwarding, including the token query parameter and matching chaos bearer token. No automatic upstream redirects; defensive response headers are applied.
- Asynchronous audit logging; a bounded retention handler targets logs older than 180 days (up to 10 batches of 500 per deployed Cron invocation).

Use only authorized targets. The gateway is a controlled HTTP experiment proxy, not a host-level network impairment tool.

## Verification

```bash
npm test
npx tsc --noEmit
```

[50/50 tests passed at `a95a0e79`](https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/runs/47049589111), verified 2026-12-03, alongside typechecking. Tests involving external DNS and upstream requests can be network-sensitive. This is a regression snapshot, not a production benchmark or certification.

[Gateway implementation](src/index.ts) · [Control-plane engineering notes](https://github.com/AndrewWangDev/Panic_Design/blob/main/docs/engineering.md)

---

<div align="center"><p><strong>Start with a policy. End with evidence.</strong></p><p><a href="https://panic.andrewwangdev.com">Open Panic Design →</a></p></div>

[MIT License](LICENSE) · Built by [Andrew Wang Dev](https://andrewwangdev.com).
