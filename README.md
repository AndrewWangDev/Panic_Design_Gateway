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

The gateway is the independent data plane of [Panic Design](https://github.com/AndrewWangDev/Panic_Design). Built with Hono on Cloudflare Workers, it verifies expiring origin-scoped chaos JWTs, validates destinations and revocation state, evaluates the policy and injects a fault or proxies the request. The Gateway records eligible audit events asynchronously. Experiments run at the Gateway and use the origin's existing HTTP endpoints.

## Execution capabilities

| Policy | Behavior |
| :--- | :--- |
| `502`, `504`, `429`, `444` | Synthetic HTTP failures |
| `latency` | Configured delay and Uniform, Normal or Spikes jitter |
| `packetLoss` | Per-eligible-request probability of an empty HTTP 444 in latency mode |
| Response mutation | Empty Shell, Unexpected EOF, and Type Poisoning. [Response mutation specification](docs/engineering.md#response-mutation) |
| Scope evaluation | Policy-scoped fault injection with mandatory authorization checks. |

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
| `X-Chaos-Executed-Fault` | Authoritative Gateway execution outcome matching `ChaosLog.injectedFault` (upstream `x-panic-*` / `X-Chaos-*` headers are stripped first) |
| `401` | Missing, invalid, expired or revoked token |
| `503` | Revocation state unavailable without an acceptable cache entry |

Correlate `X-Chaos-Executed-Fault`, `tokenId`, `rayId`, `executedAt` and `statusCode`. Gateway logs inherit the token mint source (`WEB_DASHBOARD`, `AGENT_API`, or `DIRECT_DATA_PLANE` for legacy tokens). Both loss modes report `statusCode=444`. Sampled loss records `injectedFault="DROP_444"` and direct 444 records `injectedFault="444"`.

In the control plane, LGPA models latency-aware network scenarios using ingress PoP geometry, target-IP coordinates, and a 15-node simulation topology.

## Self-hosting

Requires Node.js 22.19+, Cloudflare Workers, D1, and a configured [Panic Design control plane](https://github.com/AndrewWangDev/Panic_Design).

```bash
git clone https://github.com/AndrewWangDev/Panic_Design_Gateway.git
cd Panic_Design_Gateway
npm ci
cp wrangler.example.toml wrangler.toml
cp .dev.vars.example .dev.vars
```

Bind the same D1 database used by the control plane (`database_name` and `database_id` must match). The shared D1 migration files (`0001`–`0005`) live in the [control plane repository (`prisma/migrations/`)](https://github.com/AndrewWangDev/Panic_Design/tree/main/prisma/migrations) and must be applied from that checkout before running the Gateway. Clean initialization from `0001` through `0005` is supported (in-place upgrades from pre-quota `0001`-only databases with existing user rows are not supported):

```toml
[[d1_databases]]
binding = "DB"
database_name = "panic_design"
database_id = "<same-d1-database-id-as-control-plane>"
```

Configure the dedicated `CHAOS_JWT_SECRET` to match the control plane (and optional `GATEWAY_SELF_HOSTS` / `CONTROL_PLANE_URL` aliases to block self-hosted forwarding loops). Use [`.dev.vars.example`](.dev.vars.example) as a template for local `.dev.vars`, and Wrangler for production secrets.

For **local dual-Worker testing** with the Control Plane, pass the exact same `--persist-to` directory used when running migrations and `opennextjs-cloudflare preview` in the Control Plane checkout, and set `DATA_PLANE_URL="http://127.0.0.1:8788"` in Control Plane `.dev.vars`:

```bash
# Local development sharing D1 with the Control Plane (after applying migrations with --persist-to ../.panic-d1-state)
npx wrangler dev --persist-to ../.panic-d1-state --port 8788

# Production deployment
npx wrangler secret put CHAOS_JWT_SECRET
npm run deploy
```

Review optional custom domains in [`wrangler.example.toml`](wrangler.example.toml). See [Audit log retention](docs/engineering.md#audit-log-retention) for scheduled cleanup.

## Designed for controlled experiments

- HS256 signature and expiry validation; missing signing-key configuration fails closed.
- Distributed token revocation with bounded caching and fail-closed safeguards. [Revocation behavior](docs/engineering.md#token-revocation)
- Destination validation and DNS safety checks before upstream forwarding. [Security model](docs/engineering.md#security-model)
- Chaos credentials are stripped before forwarding, including the token query parameter and matching chaos bearer token. The Gateway returns upstream redirects to the caller and applies defensive response headers.
- Asynchronous audit logging with a configurable retention schedule. [Retention policy](docs/engineering.md#audit-log-retention)

Purpose-built for controlled, HTTP-level resilience experiments. Use only authorized targets.

## Verification

```bash
npm test
npx tsc --noEmit
```

Last published `main` CI: [56/56 Vitest tests and typecheck at `ed63284`](https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/runs/50005877125).

Explore the [engineering documentation](docs/engineering.md) for implementation details and verification results.

---

<div align="center"><p><strong>Start with a policy. End with evidence.</strong></p><p><a href="https://panic.andrewwangdev.com">Open Panic Design →</a></p></div>

[MIT License](LICENSE) · Built by [Andrew Wang Dev](https://andrewwangdev.com).
