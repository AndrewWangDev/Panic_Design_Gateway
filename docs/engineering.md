# Panic Design Gateway engineering guide

[Gateway README](../README.md) · [简体中文](engineering.zh-CN.md)

## Security model

The Gateway checks the experiment JWT's HS256 signature, expiry, and destination, then evaluates revocation and the injection scope. `Global` scope covers all authorized requests. Other supported scopes use request metadata. Requests outside the configured scope pass through without the selected fault after the authorization and destination checks. The Gateway removes experiment credentials before forwarding and does not follow redirects automatically.

The destination checks reject private or otherwise sensitive IP addresses, official gateway domains, the Gateway's own incoming request hostname / `Host` header, and any configured self-domain aliases (`GATEWAY_SELF_HOSTS`, `SELF_DOMAINS`, `DATA_PLANE_URL`, `CONTROL_PLANE_URL`). Upstream URLs are constructed from the validated origin with explicit pathname/search assignment and post-construction re-validation so special paths (including leading double-slash paths) preserve the validated destination host. For hostnames, the Gateway checks DNS answers before forwarding. Workers `fetch()` resolves the hostname separately and offers no socket-level IP pinning to the checked address. A DNS answer can change between validation and connection. See the [request handler](../src/index.ts).

### Token revocation

Each Worker isolate reuses cached D1 revocation state for less than 5 seconds. The first request at or after the 5-second mark checks D1 again. Only on a D1 read error may it use a cached record less than 60 seconds old, measured from the original cache timestamp. If the read fails and no acceptable cache entry exists, the Gateway rejects the request with HTTP 503. A revoked token, deleted account (`githubId IS NULL`), missing record, or mismatch with the user's current signing salt produces HTTP 401.

To verify experimental token revocation, repeat the Gateway request after the nominal cache window with D1 available and check for HTTP 401. During a D1 read failure, an isolate can still use an active record cached within the fallback window.

## Response mutation

A response is eligible for mutation when a matched `latency` policy selects a mutation and the request reaches the upstream response handling path. `HEAD` responses and statuses `101`, `204`, `205`, and `304` have no response body to mutate and pass through with `X-Chaos-Mutation-Skipped`.

| Mode | Behavior |
| :--- | :--- |
| Empty Shell | Replaces the response body with a fixed JSON shell without reading the upstream body. |
| Unexpected EOF | Keeps the first 70% of non-empty decoded text and appends a simulated error marker. Skips empty bodies with `X-Chaos-Mutation-Skipped`. |
| Type Poisoning | Parses JSON and converts numeric and boolean values across root primitives, arrays, and nested objects (preserving special property names such as `__proto__` as own keys without prototype mutation). Numeric values receive a `_Poisoned` suffix. Returns the original body unchanged with `X-Chaos-Mutation-Skipped` if parsing fails, nesting exceeds 64 levels, or no numeric/boolean values exist. |

Before setting its own headers, the Gateway strips all upstream-provided `x-panic-*` and `X-Chaos-*` headers. Unexpected EOF and Type Poisoning skip upstream bodies with a non-identity content encoding or bodies exceeding the 2 MiB read limit. The Gateway checks both declared length and bytes read. Skipped bodies pass through with `X-Chaos-Mutation-Skipped` and without `X-Chaos-Mutilated`. When a mutation succeeds, `X-Chaos-Mutilated` identifies the applied mode and `X-Chaos-Executed-Fault` / `ChaosLog.injectedFault` record `MUTATION:<mode>`. Upstream `fetch()` transport errors are isolated from Gateway-internal processing exceptions: only genuine upstream communication failures record `UPSTREAM_ERROR` or `PASSTHROUGH_UPSTREAM_ERROR` (HTTP 502), while internal processing failures return HTTP 500. See the [response handler](../src/index.ts).

## Audit events

Eligible events are queued asynchronously using the authenticated Chaos token for `tokenHint` attribution, up to five inserts per second per token per isolate. Writes can fail. Legacy 5-column schema fallback is used only when D1 reports a missing-column schema error (`no such column` / `has no column named`), never on transient runtime errors. Common credential-like query parameter names are redacted. Keep credentials and personal data out of request URLs and query values.

## Audit log retention

The Gateway writes audit events asynchronously. The [scheduled retention handler](../src/retention.ts) targets `ChaosLog` rows older than 180 days, with up to 10 batches of up to 500 rows per invocation. Unparseable timestamps are preserved.

Apply the applicable D1 migrations and configure the Gateway Cron Trigger to enable cleanup. The [Wrangler example](../wrangler.example.toml) schedules it with `17 3 * * *` (03:17 UTC daily). The schedule is configurable in Wrangler. The retention age and batch limits are defaults used by the scheduled handler.

## Development and verification

```bash
npm test
npx tsc --noEmit
```

Default unit tests mock DoH and upstream fetches so the suite runs deterministically without external network dependencies. Shared D1 schema migrations live in the control-plane repository (`prisma/migrations/`). Last published `main` CI: [`ed63284`](https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/runs/50005877125) passed typechecking and 56 tests in 3 files.

See the [control-plane engineering notes](https://github.com/AndrewWangDev/Panic_Design/blob/main/docs/engineering.md) for audit correlation and LGPA.
