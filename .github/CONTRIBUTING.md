# Contributing to Panic Design Gateway

Thank you for contributing to the **Panic Design Gateway**!

The Gateway is the data plane for [Panic Design](https://panic.andrewwangdev.com), built with [Hono](https://hono.dev) on Cloudflare Workers.

---

## Architecture Overview

```text
Request with chaos JWT
  → Signature, expiry, per-token rate limit, and destination checks
  → D1-backed revocation check, then policy scope and fault selection
  → Synthetic response or sanitized upstream forwarding
  → Asynchronous audit logging for eligible events
```

## Local Development Setup

### Prerequisites
* **Node.js**: `22.19+`
* **npm**: `v10.x` or later
* **Cloudflare Wrangler**: use the version installed by `npm ci`

### 1. Installation
```bash
git clone https://github.com/AndrewWangDev/Panic_Design_Gateway.git
cd Panic_Design_Gateway
npm ci
```

### 2. Environment Configuration
Copy the starter configuration templates:
```bash
cp wrangler.example.toml wrangler.toml
cp .dev.vars.example .dev.vars
```
Update `.dev.vars` (based on [`.dev.vars.example`](../.dev.vars.example)) for local development:
```env
CHAOS_JWT_SECRET="your-32-byte-hex-random-secret"
```

> Set `CHAOS_JWT_SECRET` to the same dedicated signing key used by the control plane. Configure the local D1 binding and migrations using the [self-hosting guide](../README.md#self-hosting). Keep `.dev.vars` and signing keys private.

### 3. Run Locally
```bash
npm run dev
```

### 4. Local verification
```bash
npm test
npx tsc --noEmit
```

---

## Coding Standards

* **Credential handling**: Remove internal experiment credentials before forwarding to the origin.
* **Destination checks**: Preserve target validation and DNS safety checks before forwarding.
* **Request-path changes**: Document any new I/O and measure its impact where relevant.
* **Commit Conventions**: Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `perf:`, `chore:`).

---

## Submitting Pull Requests

1. Fork and create a topic branch: `git checkout -b feat/your-feature`.
2. Run `npm test` and `npx tsc --noEmit`.
3. Submit your PR using our [PR Template](PULL_REQUEST_TEMPLATE.md).
4. Maintainers review pull requests before merging.
