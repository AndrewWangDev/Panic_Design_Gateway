# Panic Design Gateway 工程说明

[网关 README](../README_zh.md) · [English](engineering.md)

## 安全模型

Gateway 校验实验 JWT 的 HS256 签名、有效期和目标地址，再检查撤销状态并匹配注入范围。`Global` 范围覆盖所有已授权请求，其他支持的范围按请求元数据匹配。未命中策略范围的请求在通过授权与目标检查后继续转发，跳过所选故障。网关在转发前移除实验凭证，并禁用上游重定向的自动跟随。

目标地址检查拒绝私有与敏感 IP、官方网关域名、网关自身的入站主机名 / `Host` 请求头以及配置的自身域名别名（`GATEWAY_SELF_HOSTS`、`SELF_DOMAINS`、`DATA_PLANE_URL`、`CONTROL_PLANE_URL`）。上游 URL 基于已校验源站显式赋值路径与查询参数并在构造后二次校验，确保含前导 `//` 等特殊合法路径不会改变目标主机。对于域名，Gateway 在转发前检查 DNS 解析结果。Workers `fetch()` 会独立解析主机名，且无法在套接字层将连接固定到已检查的 IP。DNS 解析结果可能在检查与实际连接之间变化。详见[请求处理实现](../src/index.ts)。

### 令牌撤销

每个 Worker isolate 可以复用未满 5 秒的 D1 撤销记录，缓存达到 5 秒后，下一次请求会重新读取 D1。仅在 D1 读取失败时，才可使用距原始缓存时间未满 60 秒的记录。读取失败且无可用缓存时，Gateway 拒绝请求并返回 HTTP 503。令牌已撤销、账户已删除（`githubId IS NULL`）、记录缺失或与用户当前的签名盐不匹配时返回 HTTP 401。

验证实验令牌撤销时，待标称缓存窗口过去并确认 D1 可用，再次请求网关并检查 HTTP 401。D1 读取失败时，isolate 可能在回退窗口内继续使用缓存中尚未撤销的记录。

## 响应变异

请求命中配置了响应变异的 `latency` 策略，并进入上游响应处理流程时，才会考虑变异。`HEAD` 响应和状态码为 `101`、`204`、`205`、`304` 的响应没有可变异的正文，跳过变异并设置 `X-Chaos-Mutation-Skipped`。

| 模式 | 行为 |
| :--- | :--- |
| Empty Shell | 无须读取上游正文，直接替换为固定的 JSON 空壳。 |
| Unexpected EOF | 保留非空解码文本的前 70% 并附加模拟错误标记；空正文跳过变异并返回 `X-Chaos-Mutation-Skipped`。 |
| Type Poisoning | 解析 JSON，将根节点、数组及嵌套对象中的数字与布尔值转换为字符串（使用无原型对象属性定义安全保留 `__proto__` 等特殊属性名），数字值另加 `_Poisoned` 后缀。解析失败、嵌套深度超过 64 层或无可变异值时原样返回并附带 `X-Chaos-Mutation-Skipped`。 |

网关在写入自有诊断头之前会无条件清除上游响应中的 `x-panic-*` 与 `X-Chaos-*` 保留头。Unexpected EOF 和 Type Poisoning 会跳过非 identity 内容编码或超过 2 MiB 读取上限的正文，同时检查声明长度与已读字节数。跳过时透传正文并附带 `X-Chaos-Mutation-Skipped`（不设置 `X-Chaos-Mutilated`）；仅在实际完成变异时设置 `X-Chaos-Mutilated`，并将 `X-Chaos-Executed-Fault` 与 `ChaosLog.injectedFault` 记为 `MUTATION:<模式>`。上游 `fetch()` 通信异常与网关内部处理异常严格分离：仅真正的上游通信失败记录为 `UPSTREAM_ERROR` 或 `PASSTHROUGH_UPSTREAM_ERROR`（HTTP 502），网关内部处理异常返回 HTTP 500。详见[响应处理实现](../src/index.ts)。

## 审计事件

符合条件的事件使用实际通过鉴权的 Chaos Token 生成 `tokenHint` 并异步写入，每个 isolate 中每枚令牌每秒最多写入五条。写入可能失败；仅当 D1 返回明确缺列错误（`no such column` / `has no column named`）时才回退旧版 5 字段兼容写入，瞬时运行错误不会降级落库。网关按名称遮盖常见的凭证类查询参数。请避免在请求 URL 及查询参数值中放入凭证或个人数据。

## 审计日志保留

Gateway 异步写入审计事件。[定时清理实现](../src/retention.ts)处理超过 180 天的 `ChaosLog` 记录，每次最多 10 批，每批最多 500 行。无法解析时间戳的记录保留。

应用对应的 D1 迁移并配置 Gateway Cron Trigger 后启用清理。[Wrangler 配置示例](../wrangler.example.toml)使用 `17 3 * * *`（UTC 每日 03:17）。清理计划可在 Wrangler 中配置，保留天数和批量上限由定时处理器采用默认值。

## 开发与验证

```bash
npm test
npx tsc --noEmit
```

默认单元测试通过内置 Mock 隔离 DoH 与上游请求，可在无外部网络依赖的环境下稳定复现。共享 D1 迁移文件位于控制面仓库 `prisma/migrations/`。最近一次已发布 `main` CI：[`ed63284` 的 CI](https://github.com/AndrewWangDev/Panic_Design_Gateway/actions/runs/50005877125) 通过了类型检查和 3 个文件中的 56 项测试。

审计关联与 LGPA 详见[控制面工程说明](https://github.com/AndrewWangDev/Panic_Design/blob/main/docs/engineering.zh-CN.md)。
