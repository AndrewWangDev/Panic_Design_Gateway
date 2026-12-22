<div align="center">
  <h1>Panic Design Gateway</h1>
  <p><strong>面向可控 HTTP 混沌实验的独立边缘执行引擎。</strong></p>
  <p>校验策略，注入故障，记录结果。</p>
  <p><a href="https://panic.andrewwangdev.com"><strong>在线控制台</strong></a> · <a href="https://github.com/AndrewWangDev/Panic_Design/blob/main/README_zh.md">控制面</a> · <a href="#快速体验">快速体验</a> · <a href="#自主部署">自主部署</a> · <a href="README.md">English</a></p>
  <a href="https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/workflows/ci.yml"><img alt="数据面 CI" src="https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/workflows/ci.yml/badge.svg?branch=main" /></a>
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" /></a>
  <img alt="Hono / Workers" src="https://img.shields.io/badge/runtime-Hono_%2F_Workers-65bca2?style=flat-square" />
</div>

![Panic Design Gateway 请求处理流程](docs/readme/request-flow.svg)

Gateway 是 [Panic Design](https://github.com/AndrewWangDev/Panic_Design) 的独立数据面，基于 Hono 和 Cloudflare Workers。网关校验具有有效期、绑定目标的 Chaos JWT，检查目标地址及撤销状态，匹配策略后注入故障或代理请求，并异步记录符合条件的审计事件。授权源站无需安装故障注入 Agent 或 SDK。

## 执行能力

| 策略 | 行为 |
| :--- | :--- |
| `502`、`504`、`429`、`444` | 合成 HTTP 故障 |
| `latency` | 配置延迟及 Uniform、Normal、Spikes 抖动分布 |
| `packetLoss` | latency 模式下每个符合条件的请求按概率返回空正文 HTTP 444 |
| 响应内容变异 | Empty Shell、Unexpected EOF 和 Type Poisoning。详见[响应变异规范](docs/engineering.zh-CN.md#响应变异)。 |
| 流量范围匹配 | 故障注入受策略范围约束，请求必须通过授权检查。 |

**可观测丢包模拟。** 在 latency 模式下，`packetLoss` 指定每个符合条件的 HTTP 请求的模拟丢包概率。命中时，网关停止向源站转发并返回空正文 HTTP 444。直接配置 `fault="444"` 时，每个符合条件的请求都会走这一提前返回分支。客户端可通过显式响应区分故障注入与超时或无响应，并将 HTTP 444 与网关审计事件关联以确认注入。

## 快速体验

1. 通过[控制面](https://panic.andrewwangdev.com)、MCP 或 REST 为授权的公开源站签发短时令牌。
2. 安全地将 `PANIC_TOKEN` 设置为签发的 JWT，通过专用请求头发送选定的只读测试流量：

```bash
curl -i -H "X-Chaos-Token: $PANIC_TOKEN" \
  "https://gateway.andrewwangdev.com/health"
```

3. 查看实际响应及关联审计事件，实验结束后通过控制面撤销对应令牌。使用授权源站实际存在的路径，不要将凭证输出至公共日志。

## 读取遥测

| 信号 | 含义 |
| :--- | :--- |
| `x-panic-colo` | 实际报告的入口边缘节点代码 |
| `x-panic-w1` | 入口 PoP 坐标或 `unknown` |
| `x-panic-w3` | 令牌内目标坐标或表示未设置的哨兵值；控制面可以使用离线 DB-IP 数据查询 |
| `x-panic-t2` | 策略计算得到的注入延迟 |
| `x-panic-t3` | 从开始上游 `fetch()` 到其返回响应时的耗时 |
| `X-Chaos-Executed-Fault` | 与 `ChaosLog.injectedFault` 一致的网关权威实际执行结果（转发响应前已清除上游 `x-panic-*` / `X-Chaos-*` 头） |
| `401` | 令牌缺失、无效、过期或被撤销 |
| `503` | 撤销状态不可用且没有可接受的缓存 |

通过 `X-Chaos-Executed-Fault`、`tokenId`、`rayId`、`executedAt` 和 `statusCode` 关联事件。网关日志继承令牌签发来源（`WEB_DASHBOARD`、`AGENT_API`，无 `source` 的旧令牌回退为 `DIRECT_DATA_PLANE`）。两种丢包模式都记录 `statusCode=444`，概率丢包的 `injectedFault` 为 `"DROP_444"`，直接 444 模式为 `"444"`。

控制面的 LGPA 结合入口 PoP 的地理位置、目标 IP 坐标和由 15 个节点组成的模拟拓扑，对考虑延迟的网络场景建模。

## 自主部署

需要 Node.js 22.19+、Cloudflare Workers、D1，以及已配置的 [Panic Design 控制面](https://github.com/AndrewWangDev/Panic_Design)。

```bash
git clone https://github.com/AndrewWangDev/Panic_Design_Gateway.git
cd Panic_Design_Gateway
npm ci
cp wrangler.example.toml wrangler.toml
cp .dev.vars.example .dev.vars
```

绑定与控制面完全相同的 D1 数据库（`database_name` 与 `database_id` 必须一致）。共享 D1 迁移 SQL 文件（`0001`–`0005`）统一维护在[控制面仓库的 `prisma/migrations/`](https://github.com/AndrewWangDev/Panic_Design/tree/main/prisma/migrations) 目录中，启动或部署网关前需先在控制面仓库执行迁移。支持从空库按 `0001`–`0005` 全量初始化（不支持从仅含 `0001` 且已有用户数据的早期数据库原地升级）：

```toml
[[d1_databases]]
binding = "DB"
database_name = "panic_design"
database_id = "<与控制面一致的-d1-database-id>"
```

配置与控制面一致的专用 `CHAOS_JWT_SECRET`（可选配置 `GATEWAY_SELF_HOSTS` / `CONTROL_PLANE_URL` 阻止自托管别名自环转发）。本地开发参考 [`.dev.vars.example`](.dev.vars.example) 配置 `.dev.vars`，生产环境使用 Wrangler 配置密钥。

如需在**本地与控制面双 Worker 联调**，请使用与控制面迁移和 `opennextjs-cloudflare preview` 完全相同的 `--persist-to` 目录，并在控制面 `.dev.vars` 中设置 `DATA_PLANE_URL="http://127.0.0.1:8788"`：

```bash
# 本地启动并与控制面共享 D1（需先在控制面使用 --persist-to ../.panic-d1-state 完成迁移）
npx wrangler dev --persist-to ../.panic-d1-state --port 8788

# 生产部署
npx wrangler secret put CHAOS_JWT_SECRET
npm run deploy
```

在 [`wrangler.example.toml`](wrangler.example.toml) 中核对可选的自定义域名。定时清理的配置见[审计日志保留](docs/engineering.zh-CN.md#审计日志保留)。

## 为可控实验而设计

- HS256 签名和有效期校验；未配置签名密钥时拒绝执行。
- 分布式令牌撤销，采用有界缓存和故障时拒绝请求的保护机制。详见[撤销机制](docs/engineering.zh-CN.md#令牌撤销)。
- 转发至上游前验证目标地址并执行 DNS 安全检查。详见[安全模型](docs/engineering.zh-CN.md#安全模型)。
- 向源站转发前移除实验凭证，包括令牌查询参数及匹配的 Chaos Bearer Token。不自动跟随上游重定向，并设置防御性响应头。
- 异步记录审计事件，日志清理计划可配置。详见[保留策略](docs/engineering.zh-CN.md#审计日志保留)。

专为可控的 HTTP 层韧性实验设计。仅测试经过授权的目标。

## 工程验证

```bash
npm test
npx tsc --noEmit
```

最近一次已发布 `main` CI：[`ed63284` 的 CI](https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/runs/50005877125) 通过了全部 56 项 Vitest 测试与类型检查。

请参阅[工程文档](docs/engineering.zh-CN.md)，了解实现细节及验证结果。

---

<div align="center"><p><strong>从签名策略开始，以可关联的证据结束。</strong></p><p><a href="https://panic.andrewwangdev.com">打开 Panic Design →</a></p></div>

[MIT 协议](LICENSE) · Built by [Andrew Wang Dev](https://andrewwangdev.com)。
