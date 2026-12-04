# Panic Design Gateway engineering guide

[Gateway README](../README.md) · [简体中文](engineering.zh-CN.md)

## Security model

The Gateway checks the experiment JWT's HS256 signature, expiry, and destination, then evaluates revocation and the injection scope. `Global` scope covers all authorized requests. Other supported scopes use request metadata. Requests outside the configured scope pass through without the selected fault after the authorization and destination checks. The Gateway removes experiment credentials before forwarding and does not follow redirects automatically.

The destination checks reject private or otherwise sensitive IP addresses. For hostnames, the Gateway checks DNS answers before forwarding. Workers `fetch()` resolves the hostname separately and offers no socket-level IP pinning to the checked address. A DNS answer can change between validation and connection. See the [request handler](../src/index.ts).

### Token revocation

Each Worker isolate reuses cached D1 revocation state for less than 5 seconds. The first request at or after the 5-second mark checks D1 again. Only on a D1 read error may it use a cached record less than 60 seconds old, measured from the original cache timestamp. If the read fails and no acceptable cache entry exists, the Gateway rejects the request with HTTP 503. A revoked token, missing record, or mismatch with the user's current signing salt produces HTTP 401.

To verify experimental token revocation, repeat the Gateway request after the nominal cache window with D1 available and check for HTTP 401. During a D1 read failure, an isolate can still use an active record cached within the fallback window.

## Response mutation

A response is eligible for mutation when a matched `latency` policy selects a mutation and the request reaches the upstream response handling path. `HEAD` responses and statuses `101`, `204`, `205`, and `304` have no response body to mutate.

| Mode | Behavior |
| :--- | :--- |
| Empty Shell | Replaces the response body with a fixed JSON shell without reading the upstream body. |
| Unexpected EOF | Keeps the first 70% of the decoded text and appends a simulated error marker. |
| Type Poisoning | Parses JSON and converts numeric and boolean object fields to strings. Numeric values receive a `_Poisoned` suffix. The decoded text is returned unchanged if parsing or transformation fails. |

Unexpected EOF and Type Poisoning skip upstream bodies with a non-identity content encoding or bodies exceeding the 2 MiB read limit. The Gateway checks both declared length and bytes read. Skipped bodies pass through with `X-Chaos-Mutation-Skipped`. The mutation path uses `X-Chaos-Mutilated` to identify the selected mode. See the [response handler](../src/index.ts).

## Audit events

Eligible events are queued asynchronously, up to five inserts per second per token per isolate. Writes can fail. For older database schemas, the legacy write can omit newer correlation fields. Common credential-like query parameter names are redacted. Keep credentials and personal data out of request URLs and query values.

## Audit log retention

The Gateway writes audit events asynchronously. The [scheduled retention handler](../src/retention.ts) targets `ChaosLog` rows older than 180 days, with up to 10 batches of up to 500 rows per invocation. Unparseable timestamps are preserved.

Apply the applicable D1 migrations and configure the Gateway Cron Trigger to enable cleanup. The [Wrangler example](../wrangler.example.toml) schedules it with `17 3 * * *` (03:17 UTC daily). The schedule is configurable in Wrangler. The retention age and batch limits are defaults used by the scheduled handler.

## Development and verification

```bash
npm test
npx tsc --noEmit
```

Tests involving external DNS and upstream requests can be network-sensitive. On 2026-12-04, [CI at `be5b79e`](https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/runs/47335568461) passed typechecking and all 50 tests.

See the [control-plane engineering notes](https://github.com/AndrewWangDev/Panic_Design/blob/main/docs/engineering.md) for audit correlation and LGPA.
