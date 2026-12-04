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

Gateway 是 [Panic Design](https://github.com/AndrewWangDev/Panic_Design) 的独立数据面，基于 Hono 和 Cloudflare Workers。网关校验具有有效期、绑定目标的 Chaos JWT，检查目标地址及撤销状态，匹配策略后注入故障或代理请求，并异步持久化审计事件。授权源站无需安装故障注入 Agent 或 SDK。

## 执行能力

| 策略 | 行为 |
| :--- | :--- |
| `502`、`504`、`429`、`444` | 合成 HTTP 故障 |
| `latency` | 配置延迟及 Uniform、Normal、Spikes 抖动分布 |
| `packetLoss` | latency 模式下每个符合条件的请求按概率返回空正文 HTTP 444 |
| 响应内容变异 | Empty Shell、Unexpected EOF 文本截断或 Type Poisoning；压缩或过大正文可能跳过变异 |
| 流量范围匹配 | Global 或受支持的请求元数据；未命中范围时跳过故障注入，但不跳过授权校验 |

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
| `x-panic-t3` | 围绕上游 `fetch()` 的耗时，不是完整正文传输时间 |
| `401` | 令牌缺失、无效、过期或被撤销 |
| `503` | 撤销状态不可用且没有可接受的缓存 |

通过 `tokenId`、`rayId`、`executedAt` 和 `statusCode` 关联事件。网关日志继承令牌签发来源。两种模式都记录 `statusCode=444`，概率丢包的 `injectedFault` 为 `"latency"`，直接 444 模式为 `"444"`。控制面的 LGPA 地图是模拟拓扑，不是实际 Anycast 路由记录。

## 自主部署

需要 Node.js 22.12+、Cloudflare Workers、D1，以及已配置的 [Panic Design 控制面](https://github.com/AndrewWangDev/Panic_Design)。

```bash
git clone https://github.com/AndrewWangDev/Panic_Design_Gateway.git
cd Panic_Design_Gateway
npm ci
cp wrangler.example.toml wrangler.toml
```

绑定与控制面相同的 D1 数据库，应用对应 Schema 迁移：

```toml
[[d1_databases]]
binding = "DB"
database_name = "panic_design"
database_id = "<your-d1-database-id>"
```

配置与控制面一致的专用 `CHAOS_JWT_SECRET`。本地开发使用 `.dev.vars`，生产环境使用 Wrangler 配置密钥：

```bash
npx wrangler secret put CHAOS_JWT_SECRET
npm run dev       # 完成本地配置后
npm run deploy    # 生产部署
```

核对 [`wrangler.example.toml`](wrangler.example.toml) 中可选的自定义域名及保留策略定时配置。示例 Cron 为 UTC `17 3 * * *`。

## 安全与运行边界

- HS256 签名和有效期校验；未配置签名密钥时拒绝执行。
- 基于 D1 的撤销检查及标称 5 秒 isolate 本地缓存。仅在 D1 读取失败时可使用未满 60 秒的旧缓存，不代表全球撤销 SLA。
- 转发前检查目的地址及 DNS。Workers `fetch()` 不提供套接字级 IP 固定能力。
- 向源站转发前移除实验凭证，包括令牌查询参数及匹配的 Chaos Bearer Token。不自动跟随上游重定向，并设置防御性响应头。
- 异步审计日志；有界保留处理器面向超过 180 天的日志，部署 Cron 后每次最多处理 10 批、每批 500 行。

仅测试经过授权的目标。Gateway 是受控 HTTP 实验代理，不是主机级网络故障注入工具。

## 工程验证

```bash
npm test
npx tsc --noEmit
```

2026-12-03 验证的 [`a95a0e79` 基线：50/50 项测试通过](https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/runs/47049589111)，类型检查通过。涉及外部 DNS 与上游请求的测试可能受到网络环境影响。该快照是回归证据，不是生产基准或认证。

[网关实现](src/index.ts) · [控制面工程设计说明](https://github.com/AndrewWangDev/Panic_Design/blob/main/docs/engineering.zh-CN.md)

---

<div align="center"><p><strong>从签名策略开始，以可关联的证据结束。</strong></p><p><a href="https://panic.andrewwangdev.com">打开 Panic Design →</a></p></div>

[MIT 协议](LICENSE) · Built by [Andrew Wang Dev](https://andrewwangdev.com)。
