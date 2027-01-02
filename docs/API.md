# HNC hnc_httpd HTTP API 参考

> v6.5.0-rc.4 的读数有效期、管理写入退避和核验接口见下表。计量边界和验证范围见 [RC4 说明](v6.5/09-rc4.md)。旧版见 [RC3 说明](v6.5/08-rc3.md)和 [RC2 验收记录](v6.5/07-rc2-gate.md)。[早期 v6.5 验收](v6.5/04-v6.5-release-gate-report.md)使用不同的本地构建。
>
> v6.3.0-rc.4 的本机蜂窝、通知、USB 与热点性能接口见[本机功能](#本机功能-v630-rc4)。本机账单存储、校准和套餐的更新见第 18.2 节。
>
> v6.2.0 候选版已重新核对远程 Cookie 鉴权、第 2.1 节、手动清理与 DPI 重新绑定、第 4 节、第 5.1 至 5.3 节、第 10.6 节和文末模块更新通道。完整工程证据见 [验收记录](WORK-v6.2.0.md)。
> 其他章节保留 `695a027`、v5.x 和 v6.1.1 的历史记录。旧页面源码、动作总数和示例响应可能已变动，请结合 `daemon/hnc_httpd/server.go`、`action.go` 及当前测试核对。
>
> 本文的 `$HNC` 指服务运行目录，默认 `/data/local/hnc`。模块目录为 `/data/adb/modules/hotspot_net_ctl`。命令入口、运行环境与超时按当前生产实现核对。
> 详情页速率字段的单位见具体接口。Mbps 是十进制兆比特每秒，MB/s 是十进制兆字节每秒，1 MB/s 等于 8 Mbps。

---

## v6.5.0-rc.4 接口变化与读数口径

设备列表、实时设备与 Vector 同步的设备行可返回 `counter_gap="ipv6_without_ipv4"`。此时仅确认 IPv6 活动，缺少本轮设备计数的 IPv4 归属，不能把设备速率或用量当作实测零。它是在线行的展示标志，不能据此建账或改变设备绑定。旧端可忽略该字段。

| 接口 | 读取或处理方式 |
|---|---|
| `GET /api/devices` 和 `GET /api/live` | 共享后台速率快照，`rx_bps`、`tx_bps` 为字节每秒。缺计数时不能直接把累计量当作零。首次采样、换接口和已确认换址后先建基线。前台有在线设备时，稳定邻居也可触发计数更新。两份发布时间有效且新鲜时用其间隔换算，过期或时钟异常时使用单调时钟。 |
| `GET /api/live`、`GET /api/devices` 和 `GET /api/vector_sync` 的 `live` | `hotspot_ifindex` 是当前热点的内核接口索引。正数变化时，即使接口名和 IP 相同，也丢弃旧能力、转发和队列读数。0 或缺失表示索引未知。 |
| `GET /api/capabilities`、`POST /api/action` 的 `selfcheck_run` | 单纯刷新只读。主动复测传 `params.reprobe="1"`。检查自检的 `cap_probe`、能力快照和队列记录的 `probe_id`，同时核对 `probe_iface`、`probe_ifindex`、`probe_complete` 和时间。仅本轮标识相符且 `refresh=fresh` 才能确认本次复测。旧版快照两侧均无编号时可读取，不能据此确认新一轮复测。 |
| `GET /api/dataplane_verify` | 设备详情复用已有只读接口。结合接口、设备、时间和方向核对目标与队列。在同一归属下取得连续样本后才使用 `down_delta_bytes`、`up_delta_bytes`。命中表示该队列有增量。客户端实收仍需单独测量。 |
| `GET /api/dpi_state` | 响应及有效状态中提供 `quic_available` 和 `udp_443_visibility`。后者为 `partial`。仅当当前热点会话和计数均有效时展示 `state.stats.quic_handshakes`，0 表示已观测而未识别到握手。无效或旧快照省略计数。握手已含在 TLS 事件中。 |
| `POST /api/dpi_rules` 和 `dpi_rules_reset` 动作 | `detail` 中 `reload_notification=sent` 表示已经发出通知，`activation=pending` 表示生效仍待确认。实际采用的规则版本查 `state.l3_rule_version`。读取或编译失败期间可能仍在使用上次有效规则。 |
| `GET /api/selfcheck` | 网络区新增 `local_route`。原有热点、系统共享和上游出口检查保留。本机有路由、系统启用共享和终端实际联网分别判定。 |
| 管理写入 | 同一身份在滑动 60 秒窗口共用 60 次配额。HTTP 429 的 `Retry-After` 与 `retry_after_sec` 都给出向上取整的整数秒数。等待后允许用户手动重试，客户端不自动重发变更。 |

## 0. 总览

### 0.1 监听端口

| 端口 | 协议 | 绑定 | 用途 | 开启条件 |
|---|---|---|---|---|
| 8444 | HTTP(明文) | `127.0.0.1` 固定 | 本机 KSU/SukiSU WebUI(通过 `ksu.exec` 跑 `curl`) | `-loopback-port`>0(默认 8444) |
| 8443 | HTTPS(自签 ECDSA P-256,10 年) | `-bind` 指定(热点 IP 或 `0.0.0.0`) | 热点内其它设备的浏览器远程访问 | 传了 `-bind`(`rules.json.remote_enabled=true` 时由 service/watchdog 拉起) |
| 8080 | HTTP | 同 `-bind` | 只做 `308` 跳转到 `https://<本机到达地址>:8443<原 URI>` | 传了 `-bind` 且 `-http-port`>0 且未 `-no-tls` |

- 8443 与 8444 **共用同一个 handler**,路由完全一致;区别只在鉴权分支(见 §1)。
- `-bind` 只允许 RFC1918 私网 / 127/8 / `0.0.0.0`(`validateBindAddress`)。注意 Go 在 `0.0.0.0` 上用 `tcp` 监听时是**双栈**,IPv6 客户端也能连。
- 证书:`$HNC/data/httpd_cert.pem`(0644)+ `httpd_key.pem`(0600);SAN = bind IP(非 0.0.0.0 时)+ `127.0.0.1` + `localhost`。
- 服务器超时:ReadHeader 10s / Read 30s / **Write 60s** / Idle 60s(8080 跳转服务 5/10/10s)。长耗时写操作会被 60s 写超时切断连接,但后台脚本继续跑完。

### 0.2 中间件链(外 → 内)

```
securityHeaders → accessLogMiddleware(含 panic recover)→ authMiddleware → ServeMux
```

- **securityHeaders**:所有响应(含 401/302)都带
  `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://127.0.0.1:8444; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`、
  `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`。
  → 新前端若由 httpd 托管,不能引外部 CDN 脚本/样式;只能 `connect-src 'self'` 与 `http://127.0.0.1:8444`。
- **accessLog**:每请求写一行到 `$HNC/logs/httpd.log`(`ip method path status 耗时`);handler panic → 500 纯文本 `internal error`。
- **所有 `writeJSON` 响应**额外带 `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`、`Pragma: no-cache`、`Expires: 0`、
  `Content-Type: application/json; charset=utf-8`。JSON 由 `json.Encoder` 输出,**末尾带一个 `\n`**。

### 0.3 路由总表(40 个 mux 路由注册 + `/api/action` 下 38 个 action)

| # | 方法 | 路径 | 鉴权 | 分组 |
|---|---|---|---|---|
| 1 | GET | `/` | 公开 | §13 |
| 2 | GET | `/static/app.js`、`/static/style.css` | 公开 | §13 |
| 3 | GET | `/pair` | 公开 + unauth 限流 | §10 |
| 4 | POST | `/api/pair/verify` | 公开 + unauth 限流 + PIN 限流 | §10 |
| 5 | POST | `/api/logout` | 公开(自行解析 cookie) | §10 |
| 6 | GET | `/api/health` | 公开 | §12 |
| 7 | GET | `/changelog.html` | 公开 | §13 |
| 8 | GET | `/json-health.html` | 公开 | §13 |
| 10 | GET | `/api/whoami` | 需鉴权(仅 cookie 身份有意义) | §10 |
| 11 | GET | `/api/tokens` | 需鉴权 | §10 |
| 12 | GET | `/api/devices` | 需鉴权 | §2 |
| 13 | GET | `/api/templates` | 需鉴权 | §2 |
| 14 | GET | `/api/live` | 需鉴权 | §3 |
| 15 | GET | `/api/events` | 需鉴权(SSE) | §3 |
| 16 | GET | `/api/stats` | 需鉴权 | §4 |
| 17 | GET | `/api/online_hours` | 需鉴权 | §4 |
| 18 | GET | `/api/dpi_history` | 需鉴权 | §4/§5 |
| 19 | GET | `/api/dpi_state` | 需鉴权 | §5 |
| 20 | GET | `/api/dpi_probe` | 需鉴权 | §5 |
| 21 | GET | `/api/app_limits` | 需鉴权 | §5 |
| 22 | GET | `/api/self` | 需鉴权 | §5 |
| 23 | GET | `/api/self/ifaces` | 需鉴权 | §5 |
| 24 | GET | `/api/self/attrib` | 需鉴权 | §5 |
| 25 | POST | `/api/self/toggle` | 需鉴权 + requireMutation | §5 |
| 26 | POST | `/api/self/auto_expand/toggle` | 需鉴权 + requireMutation | §5 |
| 27 | POST | `/api/self/auto_promote/toggle` | 需鉴权 + requireMutation | §5 |
| 28 | GET | `/api/alerts` | 需鉴权 | §6 |
| 29 | GET | `/api/alert_config` | 需鉴权 | §6 |
| 30 | GET | `/api/logs` | 需鉴权 | §7 |
| 31 | GET | `/api/config` | 需鉴权 | §8 |
| 32 | GET | `/api/iface_info` | 需鉴权 | §9 |
| 33 | GET | `/api/offload_status` | 需鉴权 | §11 |
| 34 | GET | `/api/sla` | 需鉴权 | §11 |
| 35 | POST | `/api/export` | 需鉴权 + requireMutation | §11 |
| 36 | GET | `/api/exports` | 需鉴权 | §11 |
| 37 | GET | `/api/exports/<name>.zip` | 需鉴权 | §11 |
| 38 | GET | `/api/capabilities` | 需鉴权 | §12 |
| 39 | GET | `/api/metrics` | 需鉴权 | §12 |
| 40 | POST | `/api/action` | 需鉴权 + CSRF + 写限流 + 全局串行 | §14 |

> v5.19 另注册了 `/api/sim`、`/api/phone_usage`、`/api/app_time`、`/api/dpi_unknown` 四个 GET 路由及一批新 action,见 §18。

(表中 40 行与 `server.go handler()` 里的 40 个 `mux.Handle/HandleFunc` 一一对应;`/static/` 前缀只认两个文件名,`/api/exports/` 前缀按文件名下载。
未注册的任何路径都会落到 `/` 的 handler:已鉴权 → `404 page not found`(纯文本);未鉴权 → 401/302,因为不在公开白名单。)

> **方法检查说明**:除明确写了"仅 POST/GET"的端点外,大多数 GET 端点**不校验方法**(POST/PUT 也会返回同样内容)。新前端请只用文档标注的方法。

---

## 1. 鉴权、限流与错误格式

### 1.1 三种身份

| 身份 | 如何获得 | 典型调用方 | 能力 |
|---|---|---|---|
| **本机 root(loopback secret)** | 连接来自 loopback(`127.0.0.1`/`::1`/`::ffff:127.0.0.1`)**且**请求**没有** `Origin` 与 `Referer` 头 **且** `X-HNC-Local-Admin: <64 位 hex>` 与 `$HNC/run/local_admin.secret` 内容常量时间比较相等 | KSU WebUI 通过 `ksu.exec("curl …")` | 全部接口,且是唯一能调用 loopback-only action(`pair_revoke`、`auth_required_set`、`remote_enabled_set`)的身份;写限流 key 固定为 `wr-loopback`(所有本机调用共享 60 次/分钟) |
| **远程 cookie** | `POST /api/pair/verify` 输入正确 PIN 后下发 `hnc_token` cookie | 热点内浏览器 | 除 loopback-only action 外全部;`/api/whoami` 只对它有意义 |
| **匿名** | — | — | 只能访问公开白名单 |

`local_admin.secret`:由 `service.sh` 启动时生成,`0600 root`,内容 32 字节随机数的 64 位 hex(大小写都认,首尾空白会被 trim)。磁盘文件不是合法 64 hex 时**拒绝所有** secret 请求。

### 1.2 authMiddleware 决策顺序(`middleware.go`)

1. 公开路径为 `/`、`/index.html`、`/pair`、`/changelog.html`、`/json-health.html`、`/hyalite.js`、`/api/pair/verify`、`/api/health`、`/api/logout` 和前缀 `/css/`、`/js/`。静态文件须已注册。配对与登出由各自处理函数继续核验。
2. 连接来自 loopback:
   - 无 `Origin` 且无 `Referer`:
     - secret 校验通过 → 放行(context 里**没有** token);
     - `local_admin.secret` 文件不存在 → 仅 `/api/health` 放行,其余 401(fail-closed);
     - 文件存在但头缺失/错误 → 401。
   - 有 `Origin` 或 `Referer`(浏览器发起,防 DNS rebinding)→ 继续走下面的 cookie 流程,secret 头被忽略。
3. 读取 `hnc_token`。缺失或为空时返回 401，保留浏览器状态。格式为 `<TokenID 11 字符>.<Secret 32 字符>`，base64url 无填充。
4. 消费 `$HNC/run/token_revoke.request` 及未处理完的 `.working`，再按文件身份、修改时间和大小同步 `remote_tokens.json`。同一存储中相同凭据和散列可以合并 bcrypt 比对。成功比对缓存 5 分钟，缓存和在途比对各限 256 条。等待结束后重新同步，每次请求单独复核当前会话。
   - 格式错误、找不到对应会话、已撤销、`last_seen` 超过 **14 天**或密码不匹配时返回 401，并清 Cookie。
   - 无法核验会话时返回 503 `session_unavailable`，不清 Cookie，允许稍后重试。
   - 核验通过后在同一临界区更新内存 `last_seen`，每 30 秒按需落盘。处理器收到核验时的 TokenID 和 Token。已经进入处理器的请求不受后续撤销追溯影响。

> `rules.json.auth_required` 字段**已不影响鉴权**(rc30.12.18 起默认拒绝),只在日志里提示;`auth_required_set` action 仍可写它。

### 1.3 Cookie 规格

```
Set-Cookie: hnc_token=<TokenID>.<Secret>; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict
清除:      hnc_token=; Path=/; Max-Age=0(-1); Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Strict
```

- 浏览器侧 30 天过期;服务端以 `last_seen` 滑动 14 天为准(14 天内有任意一次成功请求就续期)。
- 服务端存 `bcrypt(Secret, cost=10)`。缓存、并发合并和会话复核规则见第 1.2 节。
- 上例为远程 HTTPS。仅明文回环请求（本机浏览器访问 8444）在签发和清除时省略 `Secure`。管理器本机桥接仍使用本机密钥。

### 1.4 未鉴权响应

| 情况 | 响应 |
|---|---|
| 路径以 `/api/` 开头 | `401`,`Content-Type: application/json`,body 恒为 `{"error":"auth required"}`(无换行)。cookie 无效时附带清除 cookie |
| 其它路径 | `302 Location: /pair` |

前端约定:收到任意 401 → 跳 `/pair`(远程)。本机 KSU WebUI 收到 401 说明 secret 没读到/不匹配,**不要**跳 `/pair`。

### 1.5 限流与写入限制一览

| 机制 | 作用范围 | 规则 | 超限响应 |
|---|---|---|---|
| unauth 令牌桶 | 仅 `/pair`、`/api/pair/verify` | 每源 IP 容量 20、每秒补 20;LRU 最多 512 个 IP,满且全在 PIN 锁定中时退化为全局桶 50/s | `429` + `Retry-After: 2`(全局桶为 1)+ `{"error":"rate limited"}` |
| PIN 尝试 | `/api/pair/verify` | 每源 IP 60s 窗口,第 5 次消费即锁 10 分钟(即每 IP 每轮最多 4 次真比对);格式错误也消费名额;无活动配对时不消费。**v5.11 起另加全局上限:所有来源合计每 60s 最多 20 次消费** | `429` + `Retry-After` + `{"error":"too many pin attempts","locked_for_sec":N}` |
| 写频率 | `/api/action` 与使用 `requireMutation` 的写入口 | 每身份 60 次，滑动 60 秒。Cookie 身份按完整 TokenID 统计，本机桥接单列 | HTTP 429、`Retry-After` 和 JSON 中一致的 `retry_after_sec`，`ok=false` |
| 写串行 | `/api/action` | 全局 `actionMu`,所有 action 严格排队执行(排队 >200ms 会记日志) | 不拒绝,只等待 |
| 导出串行 | `/api/export`(v5.11) | 同一时刻只允许一个导出 | `409 {"error":"export already in progress"}` |
| SSE 并发 | `/api/events` | 全进程最多 64 条 | `503` + `Retry-After: 10` + `{"error":"too many SSE connections"}` |
| body 上限 | `/api/action`、requireMutation 端点 16 KiB;`/api/pair/verify` 4 KiB | 超出 → 解码失败 | action:`400 bad json`;其它:`400` |

### 1.6 requireMutation(`/api/self/*/toggle`、`/api/export` 专用)

依次检查:方法必须 POST(否则 `405` + `Allow: POST` + `{"error":"POST only"}`)→ `Content-Type` 以 `application/json` 开头(否则 `415 {"error":"content-type must be application/json"}`)→ 头 `X-HNC-CSRF: 1`(否则 `400 {"error":"csrf header missing"}`)→(v5.11)写频率限制 → body 限 16 KiB。

### 1.7 错误响应格式汇总

后端没有统一错误信封,按端点分三类:

1. **普通 JSON 端点**:`{"error":"<英文短语>"}`,可能带额外字段(如 `max_range_secs`)。HTTP 状态码有意义。
2. **"可用性"类读端点**(`/api/dpi_state`、`/api/dpi_probe`、`/api/self`、`/api/capabilities`):**读失败仍返回 200**,body 为 `{"available":false,"error":"<Go 错误串,含文件路径>",...}`。前端要看 `available` 而不是状态码。
3. **`/api/action`**:恒为 `{"ok":bool,"error"?:string,"detail"?:string}`(`error`/`detail` 为空时省略)。状态码映射见 §14.1。
4. 少数端点返回**纯文本**:`405 method not allowed`(`/api/action`、`/pair`、`/api/pair/verify`、`/api/logout` 用 `http.Error`)、`400 invalid name` / `must end in .zip`(`/api/exports/<name>`)、`404 page not found`、panic 的 `500 internal error`。

---

## 2. 设备与规则

### 2.1 GET `/api/devices` — 设备列表(合并视图)

RC3 对没有逐行 `last_seen` 的旧设备表使用 90 秒在线窗口。文件时间超前超过 5 秒也无效。过期的在线声明不再提供实时地址或作为清理依据，保留历史计数。共享内存、DPI 和邻居表可独立提供新证据。设备表与规则表中的重复 JSON 键会使该次读取不可用。模拟行不能授权真实限速或计入真实设备配额。修复损坏的规则按已有备份恢复逻辑处理，没有可靠副本时保留原始的重名配置。

共享内存 v4 帧按热点会话和接口校验。换代时原帧中的热点速率、设备行和热点连接数失效，独立的本机连接计数仍可有效。支持 JSON 回退的接口只接纳符合当前会话及接口要求的记录，调用方应区分数据暂不可用和已确认的零值。

通过鉴权后，无参数请求返回 200。先检查 `devices_available` 和 `rules_available`。设备或规则暂不可用时保留上一次可用列表，暂停清理等写操作。响应中附带的部分数据仅用于诊断。应用控制分别看 `app_controls_available` 和 `app_controls_sync_pending`。

- `data/devices.json` 是看门狗写入的观测表。`data/rules.json` 保存控制目标，`data/device_names.json` 中的手动名优先于自动识别。读缓存按文件身份、时间和大小复核。当前 DPI 共享内存和只读邻居补充数据可以参与合并，重复读取同一份证据不能使其续期。
- 在多个受管 Wi-Fi 下游并存时，`iface` 随本次会话中实际确认的设备归属返回。额外接口设备可在线且有累计流量。DPI 采集仍受采集接口约束，不能直接把主接口同地址的标签套给它。动作回执的 `readback` 表示当时的规则读回，持续的客户端吞吐需要另行测量。
- `status` 表示通行状态。黑名单为 `blocked`，规则可用且未被封禁为 `allowed`。规则未知时以 `rules_available=false` 为准，观测行可显示 `unknown`。不要用 `status` 推导是否在线。
- `online` 是结合热点状态和客户端证据的结论。正常观测窗口为 90 秒，兼容旧表缺少观察时间时的有效地址。热点明确关闭时真实设备不得在线。`rx_bps` 和 `tx_bps` 单位为字节每秒。
- 规则、黑名单或手动名可独立形成离线行，保留速率、弱网、SQM 等目标。无 IP 时用 `-`，无速率时为 0。离线行的 `last_seen_source=observed` 表示有效的最近观察，`rule` 表示仅有规则记录时间。时间未知时 `last_seen=0`，省略来源。保护期和持久化节流余量不能作为最近在线时间。
- `cleanup_has_entry` 表示 `rules.devices` 下存在记录，空对象也算。根字段 `cleanup_revision` 为本进程对当前规则快照生成的 64 位十六进制确认值。它不授予权限，不随实时速率变化。页面必须使用同一次响应中的清单和确认值。
- 排序:按 IPv4 数值序(`-` 等非 IP 视为 0.0.0.0 排最前)。

响应:

```json
{
  "devices": [
    {
      "mac": "aa:bb:cc:dd:ee:01",          // string,devices.json 的 key(hotspotd 写小写)
      "ip": "192.168.43.23",                // string;虚行可能是 "-"
      "hostname": "Mi-10",                  // string
      "hostname_src": "manual",             // "manual" | "dhcp" | "oui" | "cache" | "mac" …(hotspotd 决定)
      "iface": "ap0",                       // string,真行才有
      "rx_bytes": 123456789,                // number,累计下载字节(iptables -d 规则计数),真行才有
      "tx_bytes": 2345678,                  // number,累计上传字节(iptables -s 规则计数),真行才有
      "status": "allowed",                  // "allowed" | "blocked"
      "last_seen": 1790000000,              // number,unix 秒
      "online": true,                       // bool
      "rx_bps": 524288,                     // number,下载速率 Byte/s
      "tx_bps": 20480,                      // number,上传速率 Byte/s
      "mark_id": 3,                         // 以下 9 个字段仅当 rules.json 有该设备规则时出现,类型照抄 rules.json
      "limit_enabled": true,
      "down_mbps": 10,                      // number,Mbps(可为小数,如 0.5)
      "up_mbps": 2,
      "delay_enabled": false,
      "delay_ms": 0,
      "jitter_ms": 0,
      "loss_pct": 0,
      "sqm_enabled": false,
      "dpi_apps": [                         // 可选,最多 5 项
        {"name": "抖音", "category": "video", "confidence": 0.92, "count": 17}
      ]
    }
  ],
  "whitelist_mode": false,                  // 原样透传 rules.json.whitelist_mode(可能为 null)
  "remote_enabled": true                    // 原样透传 rules.json.remote_enabled(可能为 null)
}
```

> 字段类型说明:rules.json 由 shell `json_set.sh` 写,数值通常是 JSON number、布尔是 JSON bool,但历史数据可能出现字符串,
> 前端解析请用 `Number()` / `=== true || === "true"` 兜底。

### 2.2 GET `/api/templates` — 限速模板

- 鉴权:需鉴权。无参数。
- 原样返回 `$HNC/data/templates.json`(文件不存在/损坏 → `{}`)。形状(由 `json_set.sh tpl_set` 写):

```json
{ "游戏": {"down_mbps": 20, "up_mbps": 5, "delay_ms": 0, "jitter_ms": 0, "loss_pct": 0} }
```

- WebUI 在本地保存模板，并经 `POST /api/action` 调用 `template_set` 或 `template_del`。失败时页面提示本地和服务端的差异。
- `template_set` 使用 `name` 和上例的五个数值字段。延迟与抖动按整毫秒保存，允许旧客户端发送等值的 `100.0`。WebUI 的丢包步长为 0.01%，接口保留更精细的十进制值。
- 应用模板时，页面分别设置或清除限速和弱网，再读取设备和规则快照核对结果。`template_apply` 只处理限速，不能代替整份模板。

### 2.3 设备写操作(均经 `POST /api/action`,详细请求格式见 §14)

| action | params(全部是字符串) | 校验 | 后端执行 | 成功 detail |
|---|---|---|---|---|
| `rule_set` | `mac` 必填;`rate_down`、`rate_up` 至少一个 | `mac` 必须匹配 `^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`(**只收小写**);速率为 `"0"` 或 `^[0-9]+(kbit\|mbit)$`,换算后 64 kbit ≤ x ≤ 10 485 760 kbit(1 mbit=1000 kbit);MAC 不能是广播/全零/热点接口自身 MAC(否则 `protected mac`) | 速率先转成 Mbps 字符串(`"500kbit"`→`"0.5"`,`"10mbit"`→`"10"`,未填方向→`"0"`)。若 `run/capabilities.json` 明确 `tc_htb=false` 且有正速率 → `unsupported`;若 `uplink_supported=false` 则上行强制为 0(无下行时直接 OK 跳过)。然后 `sh bin/apply_device_rule.sh limit <mac> <down_mbps> <up_mbps>`(10s 超时),该脚本负责 iptables mark + tc class + rules.json | `"limit applied"`;上行被降级时 `"download limit applied; uplink unsupported/disabled on this ROM, kept up=0"` |
| `template_apply` | 同 `rule_set` | 同上 | 双向均为零时转入 `rule_clear`，其余走 `rule_set`。手动选择与临时策略相同时也保存 | 同上 |
| `rule_clear` | `mac` | 小写 MAC | `apply_device_rule.sh clear <mac>` | `"limit cleared"` |
| `bl_add` | `mac` | 小写 MAC + 受保护 MAC 检查 | `apply_device_rule.sh bl_add <mac>` | `"blacklisted"` |
| `bl_del` | `mac` | 小写 MAC | `apply_device_rule.sh bl_del <mac>` | `"removed from blacklist"` |
| `delay_set` | `mac`、`delay_ms`、`jitter_ms`、`loss_pct` | 真实设备的延迟为 0–10000 整数毫秒，抖动为 0–5000 整数毫秒，丢包为 0–100 的十进制百分比。三个数值全为零时按清除处理 | 检查父类占用、HTB 和 netem 能力，锁内核对当前设备与接口，按方向设置并读回，再保存目标 | 延迟为往返增量，双向平分，奇数多出的 1 ms 给下行。抖动、丢包率按方向设置。核对 `steps.down` 和 `steps.up`。仅下行时承担全部延迟，返回 `partial`，上行显示 `unsupported` |
| `delay_clear` | `mac` | 无标记时仍清零已保存的弱网参数 | 有限速、SQM 或应用子队列时保留父类，核验弱网解除并按需重挂 SQM。没有其他使用者时再核对移除及解除打标 | 完成为 `applied`。弱网解除但 SQM 仅恢复下行时，整体为 `partial`，`steps.delay=verified`、`steps.sqm=partial`、`steps.up=unsupported`。若 SQM 全部不受支持，返回 `partial`、`steps.delay=verified`、`steps.sqm=unsupported`，保留 SQM 设置，不重新施加弱网 |
| `rule_sqm` | `mac`、`enabled` | 开启接受 `true/1/on/yes`，关闭接受 `false/0/off/no` 或空值 | 检查应用队列冲突。弱网占用时只保存 SQM 偏好，清除弱网后再启用 | 等待返回 `pending_sync`。实际队列按方向核验，双向确认为 `verified`，仅下行为 `partial` |
| `device_rename` | `mac`,`name`(可空) | `mac` 接受 `aa:bb…` 或 `aa-bb-…`,大小写均可(保存为小写冒号);`name` trim 后 ≤32 **字节**、无控制字符;空串 = 删除手动名 | 进程内互斥 + 读改写 `$HNC/data/device_names.json`(紧凑 JSON,tmp+rename)。读取时先统一旧备注的 MAC 键。文件损坏或归一后有重复键时保留原文件并返回读取失败 | `"set aa:… -> \"名字\""` / `"cleared name for …"` / `"no manual name set; nothing to clear"` |
| `whitelist_set` | `enabled` | 仅 `"true"`/`"false"` | `json_set.sh top whitelist_mode <v>`(只写 JSON,生效依赖 watchdog/iptables 同步) | 无 detail |
| `refresh` | — | 后端生成本次请求标识 | `./bin/device_detect.sh scan --request <标识>` | `detail` 为名单数量。是否完成扫描看 `status` 和 `steps.scan`，见 §11.4 |
| `cleanup_rules` | — | — | `cleanup.sh rules`(60s 超时) | 无 detail |
| `cleanup_offline_confirmed` | 必传 `targets`、`revision`，可选 `include_rules` | 见下文 | 仅勾选撤销时逐台调用 `./bin/cleanup_offline_devices.sh` | 检查 `ok`、`status`、`steps.cleanup` 和 `detail` |

**撤销设备封锁与连接封锁**

真实设备的 `bl_add`、`bl_del` 仅在改变手动黑名单且规则已核验时返回可选的 `undo_token`。设备页用 `effective.manual_blocked` 核对手动值的变化，再把原 `mac` 和凭据交给相反动作。解除时段或配额引发的断网可能只短暂生效，控制器会重新判定。若手动值没变，不提供撤销。

`conn_block_add`、`conn_block_del` 使用 `mac`、`kind`、`value`。新增时可带 `label`，并以 `expected_absent="true"` 要求目标尚不存在。删除时可用 `expected_owner` 和 `expected_owner_id` 核对原归属，手动项的归属为空字符串。撤销单条增删时，给相反动作传原目标三项及返回的 `undo_token`。服务端按原记录恢复归属和标签。标签相同的手动项仍归用户管理。

两类凭据在内存中各自只保留最近一条，服务重启后失效。没有凭据时不要自动反向提交。若后续更改使凭据失效，接口返回 HTTP 409，请重新读取。

**封锁与解封中断**

RC4 为 `bl_add` 和 `bl_del` 设置 90 秒 HTTP 响应时限。脚本回退每次最多执行 20 秒。若脚本超时、被取消或意外终止，后端最多发起一次本机 `bl_reconcile`，重新取得规则锁，以当时的持久名单为准核对这台设备。这个内部子命令不对 HTTP 开放。中断处理不会重新提交用户的封锁或解封请求。

中断响应为 HTTP 500、`ok=false`、`status=partial`。仅当校正脚本有匹配回执且存储和所需协议栈均核实后，`steps.reconciliation=verified`。此时 `rules`、`v4_block`、`v6_block` 与说明描述复查结果。原操作可能停在保存前，也可能已经保存，不得将复查结果解释为原操作成功。其余情况 `steps.reconciliation=unknown`，请核对实际状态，勿盲目重复提交。未能启动校正或进程整体停止时，也不能承诺已恢复。

**弱网和低延迟的超时与恢复**

RC3 对上述三个操作保留 120 秒 HTTP 写入时限。取得操作锁后，命令阶段共用 96 秒。弱网首次下发单步至多 45 秒。新分配设备标记、需要预留 SQM 恢复或只清除弱网参数时，单步至多 35 秒。补偿前扣除 SQM 等后续步骤需要的时间，按剩余时间为恢复预留 20–40 秒。普通单步和后台逐口重放的单次队列命令仍为 20 秒。若剩余时间不够完整执行并回收下一条命令，就停止派发。收到 `tc_busy` 或请求超时时应先读回设备、规则和状态，不自动重复发送。

`verified` 仅反映已核实的队列回执，实际 RTT、丢包和吞吐需另测。`steps.rollback=compensated` 表示已核实恢复，`rollback=failed` 或待同步时不能推断原队列已恢复。应重新获取配置与两侧实际队列，核实标记和当前接口后再修复。地址表不可用、地址换主和 IPv6 单栈须分别处理。无法证明上行路径时不显示双向成功。

**手动清理离线设备**

新版页面只调用 `cleanup_offline_confirmed`。即使确认后服务降级到旧版，旧端也会拒绝未定义动作。兼容入口 `cleanup_offline_devices` 在当前版执行相同的完整校验。`targets` 是用户确认的 1 至 128 个真实 MAC，以逗号分隔，同一地址不得重复。`revision` 原样使用 `/api/devices` 的 `cleanup_revision`。服务重启、确认值过时、缺少范围或旧页面请求时，须刷新并重新确认。格式错误返回 HTTP 400，旧确认值与新配置冲突返回 HTTP 409，无法确认的撤销返回 HTTP 500。旧的无参脚本与 `--include-with-rules` 用法已停用。

默认或 `include_rules="0"`、`"false"` 时，后端只确认本次页面能隐藏的无规则离线设备，保留所有持久化记录。重开 WebUI、设备重连或再有控制记录时恢复显示。`"1"` 或 `"true"` 请求撤销已确认的离线简单限速或空规则行。需要活动热点和可核验的接口。黑白名单、独立策略、应用控制、待同步、共享队列与无法安全判断的记录保留。两个模式都不删除设备名，不写观测表。

仅在 `ok=true`、`status="verified"`、`steps.cleanup="verified"` 时解析 `detail`。其中 `removed` 为本次允许隐藏的设备数，等于 `hidden` 数组长度，`rules_removed` 为其中永久撤销的规则数。`kept_with_rules`、`skipped_online`、`protected` 分别表示按默认设置保留、已在线或因保护条件跳过的台数。后三项与 `removed` 相加应等于请求总数。刷新确认后才能改变显示。

规则撤销每批至多 4 台，单台脚本限时 30 秒，整批脚本共用 60 秒。剩余时间不足 30 秒时不再启动下一台。HTTP 写入限时 90 秒，页面等待 98 秒，管理器中的 curl 最长等待 95 秒。返回 `partial` 时只统计已核实的撤销数。超时的那台可能已经修改内核或提交配置，先刷新并核对实际限速和健康页。遇到超时、错误回执或失联，禁止自动重发。确需继续时，重新确认剩余名单。

**速率单位小抄**:前端若以 MB/s 显示,提交前 `Mbps = MB/s × 8`;`≥1` 的整数 Mbps 发 `"<n>mbit"`,其余发 `"<round(Mbps×1000)>kbit"`(与旧 UI 的 `fmtRate` 一致)。
两个方向都为 0 时请改调 `rule_clear`(`rule_set` 要求至少一个方向非空)。

## 3. 实时速率 / live / SSE

### 3.1 速率是怎么算的(RateLoop)

- 后台 goroutine 每 **2s** 读一次 `devices.json`,对每个 MAC 用"上次字节变化的那一帧"做差分:`rx_bps = Δrx_bytes / Δt`(Byte/s,整数)。
- hotspotd 最快 5s 才刷新一次计数器,所以字节没变化时沿用上次速率;连续 **10s** 无变化才归零;两帧间隔 >120s 视为计数中断,本轮 0。
- 首次见到的 MAC 速率为 0(需要第二帧)。计数器回退(规则重建)按 0 处理。
- `/api/devices` 与 `/api/live` 共用后台速率来源。两次独立请求之间可能发生设备或规则变动。

### 3.2 GET `/api/live` — 状态条摘要(高频轮询用)

- 需鉴权。默认只返回实时摘要。传 `devices=1` 时同一响应还包含 `/api/devices` 的全部字段，包括设备、规则和应用管控可用性、清理版本与列表。
- 也可传 `devices_if_changed=<上次 devices_sig>`。签名不同时附带完整名册，相同时仍更新实时摘要。与 `devices=1` 同时指定时始终附带名册。
- `/api/live` 和 `/api/vector_sync` 的顶层字段 `core_instance` 标识本次 HTTP 服务进程，`generated_mono_ns` 是该进程启动至开始采集这帧数据的纳秒数。仅在 `core_instance` 相同时比较采样顺序。聚合响应会复用缓存，收到较早的帧时应保留更新的实时回读。切换进程后重新判断序号和采样时间。
- `/api/live` 和 `/api/vector_sync` 的 `live` 中，`effective_down_kbps` 与 `effective_up_kbps` 只计入已核实的方向和接口，单位为 kbit/s。多热点下行按已核实端口的份额求和。0 或缺失均不能说明用户取消了配置，也不能据此推断客户端吞吐量。
- `shaper_status` 可选。`verified` 表示执行回读通过，`partial` 表示仅部分覆盖，`applied` 表示已下发但尚未确认限速值，`withdrawn` 表示已临时撤销。展示时从同一帧读取 `winning_source`、`active_limiter_reason` 及速率。缺乏回执时不能拿上次的数值补齐。同名热点口或 IFB 的内核接口索引变化后，原端口回执不能确认新端口。同组其他已确认下行仍按各自份额返回。

```json
{
  "hotspot_active": true,              // bool,见下
  "hotspot_state_available": true,     // false 表示当前状态未知，不能判定为已关闭
  "iface": "ap0",                      // string,热点接口名,可能为 ""
  "hotspot_iface": "ap0",              // 同 iface(兼容字段)
  "hotspot_ifindex": 12,               // 当前内核接口索引，未知为 0
  "hotspot_ip": "192.168.43.1",        // string,该接口的私网 IPv4,取不到为 ""
  "online": 3,                         // number,online=true 的设备数
  "total": 5,                          // number,devices 数组长度(含离线虚行)
  "rx_bps": 1048576,                   // number,在线设备下载速率之和,Byte/s
  "tx_bps": 65536,                     // number,在线设备上传速率之和,Byte/s
  "devices_sig": "3f0c…(40 位 hex)",   // string,设备关键字段的 SHA-1 指纹;变了才需要重拉 /api/devices
  "backend_version": "v6.5.0-rc.4",    // string,实际运行版本
  "backend_version_code": "6049304"    // string,实际运行版本码
}
```

- `hotspot_state_available` 表明是否读到明确状态。`ACTIVE:<iface>` 指向当前接口。`INACTIVE`、`OFF`、`DOWN`、`PENDING`、`IDLE` 和 `PASSIVE` 均不激活热点。缺少状态时可能按有效的接口探测、地址或设备信息推断活动情况。缺失或损坏时的 `hotspot_active=false` 不能证明已关闭。
- 可选的 `usb_tether`、`bt_tether`、`eth_tether` 是近期共享接口名数组。记录超过 300 秒、时间明显异常或接口同时充当上游时，不把它当成当前共享。该信息不扩展 Wi-Fi 管控范围。
- `devices_sig` 还包含设备名、低延迟、白名单和识别概要等字段。它用于决定何时重读详情，实时速率需另读。

首次加载、操作后的回读和定期核对完整规则可用 `/api/live?devices=1`。普通轮询可传上次的 `devices_sig` 作为 `devices_if_changed`。签名未覆盖全部执行状态，仍需定期核对完整规则。旧服务只返回摘要或缺少名单级的应用管控状态时，按需要补读 `/api/devices`。

### 3.3 GET `/api/events` — Server-Sent Events(仅浏览器直连可用)

- 鉴权:需鉴权(EventSource 同源自动带 cookie)。并发上限 64(超出 `503`)。
- 响应头:`Content-Type: text/event-stream; charset=utf-8`、`Cache-Control: no-cache`、`Connection: keep-alive`、`X-Accel-Buffering: no`;
  服务端清除写超时,连接可长期保持。
- 事件:
  - 连上立即:`event: changed` / `data: {"reason":"connect"}`
  - 每 1.5s stat 一次 `devices.json`,mtime 变化:`event: changed` / `data: {"reason":"devices"}`
  - 每 20s 心跳注释行 `: hb`
- 事件只是"该刷新了"的信号,不携带数据;收到后调 `/api/devices`(或 `/api/live`)。
- **基线 695a027 的已知缺陷**:访问日志中间件包装了 ResponseWriter 却没有 `Unwrap()`,`SetWriteDeadline` 失败 → 该端点恒返回
  `500 {"error":"sse unsupported"}`,远程 SPA 一直在走轮询兜底。v5.11 审计已修复(见 §17)。
- 本机 KSU WebUI(`ksu.exec` + curl)无法使用 SSE,只能轮询。

## 4. 统计

以下沿用原有状态字段，补充 RC3 的读数与时间边界。设备视角的 `rx` 是下载，`tx` 是上传，均为字节。`today`、账期及自然日窗口使用手机本地日期，首个可表示时刻可能是 01:00。跨夏令时按实际日界切分。接口的 Unix 时间戳按秒表示，明确带 `_ms` 的字段除外。

`/api/stats`、`/api/online_hours` 与 `/api/usage_month` 的完整性字段如下。

| HTTP | `ok` / `available` | `data_status` | 展示方式 |
| --- | --- | --- | --- |
| 200 | 均为 true | `ok` | 可用样本，计数允许为零 |
| 200 | 均为 true | `empty` | 查询范围内尚无可用样本 |
| 200 | 均为 true | `partial` | 只显示已读部分，避免当作完整账单或计算完整占比 |
| 503 | 均为 false | `unavailable` | 读入、锁、文件代次或配置异常。保留原件，稍后重读 |

`GET /api/stats_health` 中的 `stats_sample_status` 与历史接口的 `data_status` 分开。状态包括 `ok`、`pending`（尚无有效样本）、`busy`、`unavailable`、`invalid`、`partial`、`stale`（样本超过 1,200 秒）和 `clock_untrusted`。`stats_sample_reason` 返回具体原因。`last_stats_sample_age` 按最近有效采样的秒数计算，证据不足时为 `null`。整理或重写归档不等于采样。

### 4.1 GET `/api/stats`

- `window_end` 给出该窗口采用的本地日期。`clock_pending=true` 表示设备时钟正在核实，应按响应日期标注窗口。`/api/online_hours` 也提供这两个字段。
- `counter_unverified=true` 表示有计数段缺少可核实起点。已观测的差分仍可使用，不能由首个非零累计倒推时段内用量。应同时检查 `data_status` 和各桶的 `sampled`。日期因换区重复出现时，小时图只按当前本地日展开，无法与已封账段精确重合时按不完整窗口处理。

- `range` 缺省 `today`。另可选 `week`、`month`、`all`。其中 `week`、`month` 分别含今天在内的 7、30 个自然日。`all` 自留存的最早日表起至今天，最多 90 天。
- `range=today` 可用 `include=week`、`include=month` 或 `include=week,month` 请求附加窗口。两个窗口次序可交换，重复窗口或重复参数返回 HTTP 400。各窗口共用本次请求的一份原始表和日表快照。主窗口字段不变，`included.week`、`included.month` 分别沿用对应单窗的成功或失败正文。旧服务忽略 `include` 时可单独补读。
- 原始表或写锁异常时整次请求返回 HTTP 503。仅日表异常时，今日仍可用，附加窗口各自返回 `data_status=unavailable`，无 `buckets`。日期明确的缺测标志和合计溢出仅影响包含该日期的历史窗口。
- `mac` 可选。合法 MAC 统一为小写，按别名合并。省略取所有设备合计。
- `source` 实际只有 `legacy`。为兼容旧客户端，空值、`shadow` 和 `dpi` 也返回 `source="legacy"`。非法范围、地址或来源返回 HTTP 400。
- 顶层还有 `range`、`mac`、`source`、`buckets`。每个时间桶包含 `label`、`rx`、`tx` 和 `sampled`。今天固定 24 个小时标签 `00:00` 至 `23:00`，其余用 `MM-DD`。重复小时合并，缺失的小时不造样本。`sampled=false` 表示没有可计算的区间，数值占位不能解读成实测零流量。
- 合并模拟采样的窗口和时间桶返回 `sim_included=true`。其中 `sim_rx` 和 `sim_tx` 是已包含在 `rx` 和 `tx` 中的模拟字节数。仅含模拟采样时另有 `sim=true`。没有模拟采样时省略这些字段。附加窗口分别标记。

`./bin/stats_sample.sh` 从设备计数器采样，常规 300 秒一次，热点无客户端时降频至 900 秒。`data/stats_raw.jsonl` 保留约 48 小时，`data/stats_daily.jsonl` 保留约 90 天。先按采集时的 MAC 和时间戳排序差分，跨日使用最近基线，增量归入后一个样本所在时段，再合并别名。只有起点时无法断言零。重复同秒同值仅算一次，冲突会截断差分，回卷与可疑区间标明不完整。今天有实测区间时优先使用原始差分。原始文件与日表的读取上限分别为 32 和 16 MiB。

### 4.2 GET `/api/online_hours`

`days=30` 取最近 30 个自然日，其他值为 7 天，均包含今天。`online_min[mac][YYYYMMDD]` 是按设备累计的分钟，按别名合并后每天至多 1,440 分钟。兼容字段 `hours` 按天向下取整，不到 1 小时的项目省略。

数据来自 `run/online_hours.jsonl`。看门狗通常每 5 分钟检查，约 55 分钟、跨日或正常退出时提交。旧记录缺 `m` 时沿用一行 60 分钟的历史口径，兼容已知的空时间戳前缀。读入上限 1 MiB。新连接尚未刷入文件时不要推断为从未在线。

### 4.3 GET `/api/dpi_history`

`window_end` 和 `clock_pending` 沿用当前时间判定。小时桶 `by_hour[].sampled` 区分没有样本和实测为零。落盘行的 `event_time` 表示按事件时刻归属，旧行沿用旧采样区间。`time_uncertain` 标记的字节不能进入可信的分时统计。历史写入受阻、时钟不可靠或保留了未补齐时段时，交集窗口提示 `writer_failed`。

`days` 缺省 1，最多 7 个本地自然日。可按 `mac` 过滤。`raw=1` 时另有流式写出的 `raw` 数组，调用方须等完整 JSON 到达后读取汇总字段。

`data/dpi_history/stats.YYYYMMDD.jsonl` 是主数据源，主文件缺失时才查同名 `run` 文件。读取本地日期与 UTC 文件名的并集，按实际时间戳筛选窗口。结果含 `generated_at`、`days_requested`、`window_start`、`window_end`、`sample_count`、`total_tx`、`total_rx`、`by_app`、`by_hour`、`by_client`。

HTTP 200 与 `ok=true` 表示响应已生成。数据质量另看 `history_status`。`available` 为可用，`empty` 表示当前窗口无样本，`partial` 表示部分可用，`unavailable` 表示无法给出可信统计。对应 `history_reason` 包括 `no_samples`、`aliases_unavailable`、`invalid_row`、`truncated`、`read_failed`、`writer_failed`。

### 4.4 GET `/api/usage_month`

| `history_reason` 可能的值 | 含义 |
|---|---|
| `counter_unverified` | 计量起点或相邻差分缺少必要凭据 |
| `counter_pending` | 当前读取缺失，等待同一代次的后续读数确认 |
| `handoff_unverified` | 无法精确区分设备合并或拆分边界前后的历史 |
| `period_unverified` | 原计费边界与当前日历不一致 |
| `writer_failed`、`read_failed`、`truncated`、`invalid_row` | 历史待补或时段不可信、读取失败、超过读取上限、缺少有效记录 |

这些原因用于说明数据完整度。调用方仍须先看 HTTP 状态及 `data_status`。仅有部分读数时可显示已核实的值，缺失的设备不能按零计入完整排行。判断是否超额时使用已确认用量与实际字节阈值，不能用界面四舍五入后的百分比。

`month` 表示当前自然月，`period_start` 与兼容字段 `since` 才是当前结算周期的实际开始秒数。`oldest_data` 表示可见历史起点。`devices[mac]` 中的 `rx` 与 `tx` 使用小写，旧客户端数据层读取历史响应时可兼容 `RX` 和 `TX`，禁止重复相加。

每设备按防火墙累计与 DPI 历史下限中合计较高的来源整份选用，避免把同一传输算两次。`history_reason` 说明历史缺损。结算日配置不可读时返回 HTTP 503 和 `error="billing_unavailable"`。正常热读结果仅在相同目录、控制器、账期、别名及统计代次下缓存，最多 60 秒。

控制器保留已结算时的自然日和账期起始秒。切换时区等导致日期标签仍相同而边界改变时，`history_reason="period_unverified"` 提醒当前历史不能作为可靠下限，保留已确认的计费值。

旧账可能只有总量。若 DPI 历史合计不低于旧账且有方向，使用该份拆分。旧账总量更高时，接口在 `split_unavailable` 数组中列出无法核验方向的 MAC。对这些设备只允许使用 `rx + tx`，`rx` 内的兼容合计不能显示为实际下载量。总量可用时不降低整份账单的完整性级别。

## 5. 应用 / DPI

### 5.1 GET `/api/dpi_state`

HTTP 200。`available` 指状态文件是否可读取和识别。可读时另有 `state`，无法读取时给出 `error` 和 `hint`。顶层与有效的 `state` 内都有 `capture_available`、`capture_status`、`capture_reason`。

| `capture_status` | 含义 |
| --- | --- |
| `active` | 近期有采样、有效包计数和可解析事件。仅此状态的 `capture_available` 为 true |
| `waiting` | 正在连接、等待首样本、尚无包或缺少近期事件 |
| `idle` / `disabled` | 等待热点接口或用户已关闭采集 |
| `blind` | 采集受阻、异常或证据不足以确认用量 |
| `stale` / `unknown` | 数据过期、时钟异常、快照缺失或模式不明 |

读时重新检查。状态超过 90 秒或快于当前时间超过 5 秒即失效，近期事件和采样的有效窗口为 45 秒。启动能力、累计包数和文件可读性都不能单独证明正在采集。也不能仅凭采集盲区认定硬件转发是原因。

RC3 的 `state.capture_checked_at` 为本次服务端核验的 Unix 秒数。客户端按它和本地经过的时间计算剩余有效期，不把再次收到旧文件视为采集刷新。客户端地址需要能对应设备的有效 MAC、IP 且最近观察不足 120 秒。超过窗口的历史计数可以保留，不可继续表示在线。

`state.hotspot_session_ns` 是十进制字符串，禁止转成 JavaScript 数字。`state.hotspot_evidence_ready` 表示热点快照与当前采集会话的校验结果。它不能证明抓包有效，也不等于限速命中。会话失效时，原本处于 `active` 或 `waiting` 的正常采集快照改报 `blind`。独立本机采集、手工纠正和历史用量仍按各自来源判断。

### 5.2 GET `/api/dpi_probe`

HTTP 200。`available=false` 表示启动探测尚未就绪或格式错误。可用时返回 `probe`。`af_packet_available`、`conntrack_readable` 等表示启动时的能力，旧版未上报的字段应显示未知。

`probe.offload_static_hint` 和 `offload_static_evidence` 保留启动线索。只有本次启动、同一接口代次的有效守护样本才提供 `offload_sample_available=true`、`offload_sample_iface` 与剩余寿命 `offload_sample_ttl_ms`，上限 90,000 毫秒。`offload_hint=true` 表示曾采到转发活动。界面需扣除请求耗时，在接口切换或样本到期后撤下提示。守护介入与设备限速效果分别核验。

### 5.3 GET `/api/app_limits` 与应用统计

GET 响应包含 `ok`、`items`、`include_shared_ips`。缺失配置可返回空清单，非法文件返回 HTTP 500 和 `ok=false`。条目包含 `mac`、`app_id`、`down_mbps`、`ips_total`、`ips_shared_skipped`、`ips_unscoped`、`ips_candidates`、`ip_effect_verified`、`ip_stats_source`。旧字段 `ips_limited` 仅为候选数量别名，不能作内核规则命中证明。

| `/api/action` 动作 | 参数与结果 |
| --- | --- |
| `app_limit_set` | `mac`、`app_id`、`down_mbps`。下行单位 Mbps，0 为清除，最大 10000。新增规则上限 63，保留旧配置的编辑和清理能力。与同设备下行弱网队列互斥 |
| `app_limit_clear` | `mac` 必填，省略 `app_id` 清除该设备的应用限速 |

单条限速修改或清除成功后，响应可携带顶层 `undo_token`。撤销时发送 `app_limit_set`，参数只传原 `mac`、`app_id` 和 `undo_token`。服务端在写锁内恢复变更前的精确 Mbps 值或原先的空项，仍会检查当前的队列冲突。页面新输入要求整数 kbit/s，撤销保留 API 原有的小数精度。批量清除不提供撤销。

撤销凭据仅在本次进程内有效。真实应用限速、模拟设备配置、本机采集策略分别只为最近一次有效修改保留一份快照。凭据只能成功使用一次。配置已被替换、后续已修改或服务重启时返回 HTTP 409，客户端应重读配置。没有凭据时请勿用本地缓存推算撤销参数。

`app_id` 为 1 至 64 位字母、数字、下划线、点或连字符，也可为 `user:` 加 1 至 59 位相同字符。保存后 `status=pending_sync` 表示仍需守护进程同步。通知失败返回 `ok=false`、`status=partial`，可从 `steps.config` 与 `steps.watchdog` 判明保存和通知分别到哪一步。无变化的清除请求可立即完成。

`/api/app_usage`、`/api/app_time`、`/api/dpi_unknown` 的 `days` 为 1 至 31。历史按本地自然日读取，使用与 `/api/dpi_history` 一致的 `history_status` 和 `history_reason` 分类，损坏或同小时重复计量的日表报告 `invalid_day`。时长用量另查 `usage_available`，控制状态另查 `app_controls_available` 与 `app_controls_sync_pending`，不要把采样缺失解读为限制已解除。

若关停前日表未能写入，且仍能读到失败标记，`history_last_commit` 按 `YYYYMMDD` 列出故障前日文件的修改时间，单位为 Unix 秒。值为 0 表示没有可核实的旧提交。仍有样本时返回 `partial`，没有可用样本时返回 `unavailable`。没有更早的读取错误时，原因为 `writer_failed`。读取和写入同时出错时，`history_reason` 可为 `read_failed`，仍应根据 `history_last_commit` 提示写入缺口。同一天的多种错误只计一天。此后写入新样本无法证明缺失区间已补齐。

应用限时条目的 `usage_available=false` 表示当日时长无法完整核实。如同时有 `usage_lower_bound=true`，`used_sec`、`used_min` 仅表示至少已用的时间。没有可靠下界时应显示待核实。设备别名按当前归属处理。连接更替的证据只影响时长时，相关设备的 `/api/app_time` 报告缺口，`/api/app_usage` 的已确认字节及其他设备不受影响。单台设备的时间歧义不能单独判定整个防火墙尚未同步。

**DPI 自评与样本清理**

`GET /api/dpi_eval?days=1` 也接受 `days=7`。顶层及 `fg_truth` 分别报告 `history_status` 和异常时的 `history_reason`。`available`、`empty`、`partial`、`unavailable` 区分可用样本、空窗口、部分数据和无法读取。仅在样本及时间窗可复用时使用热缓存。`dpi_eval_clear` 按 `steps.data`、`steps.run`、`steps.cache` 返回核验结果。读取中返回 `conflict`，无法确认清理时返回 `dpi_eval_clear_incomplete` 并区分 `partial` 和 `failed`。

`generated_at` 是上次回算的 Unix 秒时间戳。`methods.combined` 先考虑当前适用的 IP 或域名纠正，再取采集时的规则命中。普通域名仍无法识别就保留未知。只有无域名或公共 ECH 外层名才允许用 JA4 纠正或指纹补判。`methods.fp` 单列指纹能力。历史样本没有当时全部在线上下文，也没有热点客户端 MAC，不能用于推算客户端准确率。

本机历史结果在内存和 `data/self_studio/dpi_eval.json` 中最多复用十分钟。保存、删除或到期会改变生效的纠正集合，旧结果随即失效。`refresh=1` 触发新回算，原始样本保持不变。当前样本保存在 `data/self_studio/label_samples.YYYYMMDD.jsonl`，单日上限 4 MiB，读取兼容旧 `run/` 目录。相同包名、域名和 JA4 按十分钟去重，容忍短暂乱序，时钟大幅回拨后以重新写入的样本为准。

### 5.4 本机流量归因(self-capture)

| 方法 路径 | 说明 |
|---|---|
| GET `/api/self` | 从 dpi_state.json 取 `self` 块:`{"available":true,"self":<SelfState 或 null>,"auto_expand_enabled":bool,"auto_promote_enabled":bool}`;读失败 `{"available":false,"error":"…"}`(200)。`SelfState`:`enabled, reason?, interfaces[{name,started_at,restarts,last_error?,packets,tls_events,dns_events}]?, apps_by_uid{"<uid>"→{pkg?,display_name?,is_system?,flywheel_excluded?,uid,first_seen,last_seen,active_conns,total_conns,top_snis?,top_rules?,rule_hit_counts?,rx_bytes?,tx_bytes?,rx_bytes_delta?,tx_bytes_delta?,byte_sampler_updated_at?}}?, unknown_conns?, last_attrib_tick?, pkg_cache_size?`(见 `src/dpid/output/state.go`) |
| GET `/api/self/ifaces` | 枚举 `/sys/class/net`,按 self-capture 规则判定可用性:`{"enabled":bool,"ifaces":[{"name","oper_state","rx_bytes","eligible","reason"?}],"ap_iface":"<run/hotspot_iface 内容>","flag_path":"<绝对路径>"}`;可用的排前,组内按 rx_bytes 降序。`/sys/class/net` 读失败 → `{"error":"…"}`(200) |
| GET `/api/self/attrib?limit=N` | 读 `run/self_attrib.*.jsonl` 中文件名排序最大的那个(最新一天),返回最后 N 行(默认 200,1–2000,越界回默认):`{"file":"self_attrib.20260923.jsonl","observations":[<每行 JSON>],"shown":n,"total":<文件总行数>}`;无文件 → `{"observations":[],"note":"no self_attrib JSONL files yet (sampler may not have run)"}`;打开失败 `500 {"error":"…"}` |
| POST `/api/self/toggle` | requireMutation。请求体为 `{"enabled":true}` 或 `{"enabled":false}`，缺项、空值或格式错误返回 HTTP 400。开启时保留正在进行的快训，否则启用亮屏采集。关闭时停止采集并清除期限。 |
| POST `/api/self/auto_expand/toggle` | 同上，修改自动扩展偏好 |
| POST `/api/self/auto_promote/toggle` | 同上，修改自动提升偏好 |

上述开关成功时返回 `ok`、`enabled`、`mode`、`status`、`self_capture_enabled`、`capture_requested` 和 `dpid_synced`。策略保存成功后仍可能等待采集端同步。

切换开关或执行 `self_studio_start` 后，如回执带有非空的顶层 `undo_token`，可发送 `self_studio_start`，参数仅含 `mode="undo"` 和该 `undo_token`。这将恢复原采集模式、自动扩展和提升偏好以及快训原截止时间。原期限已过时按原长期模式运行。凭据的时效及冲突处理同单条限速撤销。

相关 action:

| action | params | 执行 / 返回 |
|---|---|---|
| `self_studio_start` | `mode` 取 `smart_screen`、`off`、`lease_15m` 或上述 `undo` | 启动快训可传 `auto_stop_min` 指定 1 至 180 分钟，默认 15 分钟。实际模式、剩余期限和同步结果见 `detail` 中的 JSON |
| `self_attrib_purge` | — | 删除 `run/self_attrib.*.jsonl`,detail `"purged N file(s)"` |
| `candidate_promote` | `apex`(域名,trim+小写后 3–253 字符、含点、`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`、无 `..`) | 追加到 `$HNC/etc/candidate_decisions.json` 的 `promote[]`(tmp+rename;文件损坏 → `read failed` 不覆盖)。detail `"approved <apex> — dpid promotes within 60s"` / `"<apex> already approved"` |
| `candidate_reject` | `apex`(同上) | 追加到 `$HNC/etc/auto_expand_blocklist.json` 的 `blocked_apex[]`。detail `"blocklisted <apex> — …"` / `"<apex> already blocklisted"` |
| `flywheel_exclude_set` | `op`=`add`\|`remove`,`pkg`=Android 包名(`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$`,3–255) | 读改写 `$HNC/etc/flywheel_exclude.json` 的 `exclude_pkgs[]`。detail `"excluded <pkg> — dpid applies within ~5 min"` / `"un-excluded …"` / `"… already excluded"` / `"… was not in the user list"`。当前用户列表可从 `/api/config.flywheel_exclude_user` 读 |
| `dpi_rebind` | 省略 `iface` 或传 `auto` 自动选择。显式指定 1 至 15 位 ASCII 字母、数字、下划线、点或短横线，不以点或短横线开头，禁止连续的点 | 分别核对 `steps.config` 和 `steps.binding`。遇停采、等待热点或采集器尚未就绪时返回 HTTP 202、`ok=false`、`status=pending_sync` 和 `steps.binding=pending`。界面显示等待原因。只有新请求与当前守护进程和接口的绑定回执一致才为 `verified`。绑定成功后另看新采集事件 |

`/api/dpi_history`(应用维度历史)见 §4.3。

本机归因开启后，若首次找不到字节来源，dpid 会按 5、10、20、40、60 秒的间隔重试，此后每分钟再试。关闭归因时取消探测。恢复后首帧建立基准，下一帧起计算增量。可在 `/api/self` 的 `self.byte_sampler_source` 和应用的 `byte_sampler_updated_at` 核对来源及采样时间。

### 5.5 本机守护流量

`GET /api/local_apps/traffic` 与 `GET /api/v6/local_apps/traffic` 接受 `period=boot|today|7d|30d` 和 `net=all|mobile|wifi`，默认查开机以来的全部网络。实时采样的租约为 8 秒，流量查询会续租。

`GET /api/vector_sync` 的 `extensions.host_guardian` 和 `modules.host_guardian` 只读取快照，不会续租。采样失败、两次采样周期未更新或租约到期后，两处都返回 `rate_source=unavailable`，收发速率不再有效。重试期间 `lease_active` 可为真。恢复后的第一帧只建立基准，`rate_warming_up=true`。

- `available` 表示可返回统计。历史可用时实时速率仍可能缺测。只有 `rate_source=ebpf_uid_map`、`rate_warming_up=false` 且仍在 `rate_valid_for_ms` 给出的有效期内，收发速率才可按字节每秒显示。`rate_source=unavailable` 时查看 `rate_reason_code`。只有 `current_state=background` 且有活跃连接或有效正速率的应用计入后台活跃数。
- `history_source` 中的 `netstats_full` 表示读取了完整历史段。`netstats_boot_limited` 表示所选时段只读到开机段。`netstats_full_boot_window` 表示按设备开机时间裁剪了完整段。`history_start` 与 `history_through` 是当前网络可见历史桶的起止时间，使用 Unix 秒，0 表示无记录。若 `history_limited=true`，所选时段可能不完整。
- `history_reason_code` 包含历史源失败原因。`netstats_too_large` 表示超过 32 MiB，截断结果不入缓存。`netstats_boot_boundary_unknown` 表示无法确定设备开机时间。`netstats_rotation_uncertain` 表示复读后仍无法确认归档与实时增量是否重叠，此时不合并两者。

### 5.6 完整 UID 与共享包

本机应用列表以 Android 的完整 `uid` 为键。`packages` 保留原始包名和大小写。`shared_uid=true` 表示多个包共用该 UID，不能把整组字节、耗电或网络规则分别算给每个成员。功耗行只有在 `wakelock_bg_available=true` 时才有后台唤醒锁读数。缺测时不能显示成零。

`GET /api/local_apps/firewall` 及其 `/api/v6/local_apps/firewall` 别名在 `reselect_uids` 列出需要重新选择的 UID。使用 `self_firewall_set` 或 `self_firewall_remove` 时，管理页把打开面板时的成员列表编码为 JSON 数组字符串传给 `params.packages`。成员或归属变化时，重新读取完整包列表，让用户确认作用范围后再提交。

## 6. 告警

看门狗和 httpd 通过 `src/dpid/alert` 记录告警。httpd 提供查询、已读确认、设备确认和清空操作。

### 6.1 GET `/api/alerts`

- 读 `run/alerts.jsonl` 最后 4 MiB,最新在前,最多 100 条;已读集合来自 `run/alerts_seen.json`(`{"ids":[…]}`,最多 1000 个)。

```json
{
  "ok": true,
  "alerts": [
    {
      "id": "unknown_device_aabbccddee01_1789998400",     // string,<kind>_<去冒号 mac>_<整点 unix 秒>(同类同设备同小时同 ID)
      "ts": 1790000000,                                     // unix 秒
      "kind": "unknown_device",                             // "unknown_device" | "anomaly_traffic" | "monthly_quota" | v5.19: "device_quota" | "phone_quota" | "app_time_warn" | "app_time_exhausted"(§18.7)
      "mac": "aa:bb:cc:dd:ee:01",                           // 可选
      "ip": "192.168.43.50",                                // 可选
      "detail": "新设备接入: …",                             // 可选,人类可读
      "extra": { "hostname": "…" },                         // 可选,任意对象
      "seen": false                                         // bool,是否已读
    }
  ],
  "unread": 1,
  "total": 1
}
```

- 日志不存在时返回成功的空列表。日志读取失败时仍返回 HTTP 200 和 `{"ok":true,"alerts":[],"unread":0,"total":0,"error_hint":"<错误>"}`。已读文件损坏、不可读或仍有未完成的恢复时返回 HTTP 503 和 `ok=false`。此时不能用空集合覆盖已有标记。
- 面板读取失败时提供重试，有缓存会注明来自上次读取。只有成功读到空列表且没有本机更新提醒时才显示“一切正常”。
- 面板按种类与主体分组。套餐区分卡槽和账期，应用时长区分设备与应用编号，设备配额区分日月周期及周期键。每组先显示最新一条，可展开其余记录并逐条确认。首次显示最多 60 组。
- 自动已读只确认打开时、第一次成功回读时和 800 毫秒后提交时都已展示的未读编号，最多 60 个。缺少可靠的初始名单、读取失败、关闭面板或切换连接时跳过。折叠行、未显示的分组和打开后新增的编号保持未读。

### 6.2 GET `/api/alert_config`

- 以 `alert.DefaultConfig()` 为底,`$HNC/data/alerts_config.json` 中同名 section **整体覆盖**(不做字段级合并):

```json
{
  "enabled": true,
  "unknown_device":  {"enabled": true,  "quiet_hour_start": 23, "quiet_hour_end": 7, "min_interval_sec": 1800},
  "anomaly_traffic": {"enabled": true,  "ratio_threshold": 3.0, "min_bytes": 54525952},
  "monthly_quota":   {"enabled": false, "limit_bytes": 0, "warn_at_pct": 80}
}
```

- 首次可信设备快照中的设备只生成站内记录。遇到落盘失败，看门狗按 MAC 保留启动时的静默标记，直到登记成功或确认离线。同时接入的新设备仍按通知设置处理。
- 异常流量每五分钟检查当前和刚结束的本地小时。样本时间是区间末端，整点的增量计入上一小时。夏令时回拨时合并同名小时，跳时略过不存在的小时。
- 与历史缺口相交的时段不能当成完整小时参与异常流量比较。无法确认时间归属的行保留原始字节，不用于触发超额策略。
- 比较基线取前七天同一小时有有效记录的天数。只有其他设备有记录时，该设备当小时计零。设备在这些时段完全没有历史样本时不告警。基线最低为 4 MiB，流量和倍数均达到阈值才告警。
- `anomaly_traffic` 的 `ts` 为记录时间，`extra.hour_start` 为流量所属小时的起始 Unix 秒，`extra.baseline_days` 为参与平均的天数。每台设备在 24 小时内只提醒一次。轮转保留冷却期内的异常记录，主动清空告警后可重新触发。

### 6.3 告警 action

| action | params | 说明 |
|---|---|---|
| `alert_mark_seen` | `ids`:逗号分隔的 ID 列表,或以 `[` 开头的 JSON 数组字符串;也接受备用键 `ids_json` | 写入 `run/alerts_seen.json`，本次标记排最前，最多保留 1000 个编号。超出容量时优先保留仍在最近 100 条中的已读编号。detail `"marked N alert(s) as seen"`(英文复数) |
| `alert_mark_known` | `mac`(`aa:bb…`/`aa-bb…`,大小写均可;由 alert 包校验,非法 → `500 write failed / invalid mac`) | 写入 `data/known_devices.json`,此后不再对该 MAC 报 unknown_device。detail `"marked <mac> as known"` |
| `alert_dismiss_all` | — | 把最近 1000 条全部标记已读。detail `"dismissed N alerts"` / `"nothing to dismiss"` |
| `alert_clear` | 省略 `kind` 或填 `all`，也可填 `leakguard` | 清空全部或仅清理隐私明文告警，并同步删除相应已读标记。日志与已读文件都准备完毕后才开始替换，日志最后提交。中断后按日志提交状态恢复。若仍无法收尾，返回 HTTP 500、`ok=false`、`status=partial`。面板在清空成功和失败后都会回读。 |
| `alert_config_set` | 必填 `section` 与 `enabled`（`"true"` 或 `"false"`），其余参数见下表 | 原子更新 `data/alerts_config.json`。原配置不可读或格式异常时保留原文件，返回 `ok=false`。检测器在下次检查时读取新配置。 |

启用 `monthly_quota` 或 `master` 后，若已有的月度计量起点未能落盘，`alert_config_set` 返回 HTTP 200、`ok=true`、`status=partial`、`steps.config=applied`、`steps.quota_baseline=pending`。下轮检查会重试，界面应提示仍有待完成的写入。

`alert_config_set` 各 section:

| section | 额外参数 | 写入内容 |
|---|---|---|
| `master` | — | 更新顶层 `enabled`，保留月度配额设置。 |
| `monthly_quota` | 单独切换开关会保留原额度与百分比。启用时必须已有额度或同时设置 `limit_gb`（0.01 至 10240 GiB）。设置额度时，`warn_pct` 取整数 1 至 99，缺省为 80，非法值拒绝保存。 | `{enabled, limit_bytes, warn_at_pct}` |
| `anomaly_traffic` | 仅切换开关时保留原阈值。设置阈值时 `ratio` 取 (0, 1000]，`min_mb` 为非负整数，缺省 52 MiB，非法值拒绝保存 | `{enabled, ratio_threshold, min_bytes}` |
| `unknown_device` | `quiet_start`/`quiet_end`:0–23(缺省 23/7);`min_interval_sec`:>0(缺省 1800) | `{enabled, quiet_hour_start, quiet_hour_end, min_interval_sec}` |

请按 `ok`、`status` 和 `steps` 判断保存结果。`detail` 用于说明。未知分区返回 HTTP 400 和 `error=bad params`。

### 6.4 隐私安检的记录与推送

`GET /api/leakguard/events` 返回按新到旧排列的 `events`。每条记录的 `hit_count` 是该 ID 的累计触发次数。`window_hits` 为返回窗口内各行的次数之和。`total_hits` 还包含已从容量窗口淘汰的触发。明细和聚合摘要都返回以下字段。

| 字段 | 含义 |
|---|---|
| `events_epoch` | 当前安检引擎的标识字符串。标识改变后应重新读取明细。 |
| `events_revision` | 当前引擎内的列表版本。新增、更新、删除记录都会推进版本。 |
| `clear_seq` | 持久化的清空代次。主动清空后递增。 |

浏览器通过 `GET /api/leakguard/stream` 订阅。首帧 `ready` 给出当前版本，历史明细由 GET 读取。`leak` 表示新增或更新，客户端按 ID 替换。默认的全部来源订阅用 `revision` 结束一批更新，其中 `previous_revision` 是起始版本，`updates` 是本批行数，`buffered_events` 和 `window_hits` 是更新后的窗口条数与触发次数。收到 `reset: true`、版本不连续、行数或次数不符时需补读明细。限定 `scope=host` 或 `scope=hotspot` 时只推送对应来源的事件，不发送全窗口的批次统计。

安检角标与普通告警分开确认。网页按清空代次、事件 ID 与已展示次数记录进度，只确认前台安检列表中已经绘制的行。筛选隐藏和分页尚未展开的记录保留未读。旧版只保存触发总数，升级后按实际展示的记录重新确认。

## 7. 日志

### 7.1 GET `/api/logs`

Query:

| 参数 | 取值 | 默认 |
|---|---|---|
| `file` | 白名单之一:`service.log` `watchdog.log` `detect.log` `iptables.log` `tc.log` `apply.log` `audit.log` `httpd.log` `hotspot.log` `stats.log` `hotspotd.log` `dpid.log` `dpid_guard.log`;或特殊值 `combined` | **必填**(不在白名单 → `400 {"error":"log file not in whitelist"}`) |
| `tail` | 整数 10–2000(越界或非数字按 300) | 300 |

- 实现:`tail -n <N> $HNC/logs/<file>`(3s 超时;失败/不存在 → 空串,不报错)。
- `combined` = `service.log`、`watchdog.log`、`detect.log` 各取 `N/3` 行,依次拼接,每段前加一行 `─── <name> ───`。

```json
{ "file": "watchdog.log", "content": "…多行文本…", "tail": 300 }
```

- `audit.log` 格式(每个 `/api/action` 一行,敏感参数 `password/pass/secret/token/pin` 已脱敏为 `<redacted>`):
  `[2026-09-23 12:00:00] tid=<TokenID 前 8 位|loopback> action=rule_set mac=aa:… rate_down=10mbit result=ok detail=limit applied`

## 8. 设置 / 偏好

### 8.1 GET `/api/config`

`tc_leaf_aqm` 返回持久设置（`auto`、`on`、`off`）。若存在有效的 `run/tc_leaf_aqm` 临时覆盖，另返回优先生效的 `tc_leaf_aqm_override`。通过 `/api/action` 的 `tc_leaf_aqm_set` 提交 `mode` 只更新默认设置。下次创建或重设限速、恢复策略时再选叶子队列。

读 `$HNC/data/rules.json`(每次读盘,不缓存)+ `run/offload_guard.json` + `run/connblock_caps.json` + `etc/flywheel_exclude.json`:

```json
{
  "auth_required": true,             // bool,rules.json.auth_required(已不影响鉴权,见 §1.2)
  "whitelist_mode": false,           // bool
  "remote_enabled": true,            // bool,8443 远程访问总开关
  "hotspot_autostart": false,        // bool,读 hotspot_auto,回退 hotspot_autostart
  "hotspot_ssid": "MyAP",            // string,omitempty
  "hotspot_delay_sec": 60,           // number,omitempty(0 时省略);读 hotspot_delay,回退 hotspot_delay_sec
  "global_shaper_enabled": false,    // bool
  "global_shaper_down": "100mbit",   // string,omitempty,tc 速率串
  "global_shaper_up": "20mbit",      // string,omitempty
  "flywheel_exclude_user": ["com.v2ray.ang"],  // []string,omitempty,用户自加的飞轮排除包名
  "clsact_bpf_mode": "auto",         // auto、on、off，缺省为 auto
  "offload_guard": {                 // 守护快照不可读时为 null，stale=true 时不可用于确认当前状态
    "stale": false,
    "mode": "auto",                  //   生效模式
    "offload_state": "ACTIVE",       //   NOMAP|IDLE|CAPABLE|ACTIVE|NOHOTSPOT|UNKNOWN|SKIPPED(off 模式)
    "fallback_active": true,         //   是否正在强制 offload 走慢路径
    "since": 1790000000,             //   兜底启用时刻(unix 秒),未启用为 0
    "detail": "已核验 tether 配额为 0，实际限速需结合命中统计",
    "last_check": 1790000060,        //   最近一轮时刻(unix 秒)
    "slowpath": "ok",                //   ok|empty|unavailable|error|n/a(未启用)
    "clsact": "skipped_pref1_mirred",//   installed|skipped_pref1_mirred|unavailable|failed|off
    "iface": "wlan2"
  },
  "conn_block_dns_layer": "available" // string,按设备域名封锁的 DNS 层:available|unavailable|unknown(尚未探测)
}
```

- 布尔字段兼容字符串 `"true"`;缺失 = false。**不返回热点密码**(`hotspot_pass` 只写不读)。

### 8.2 设置类 action

| action | params | 执行 | 备注 |
|---|---|---|---|
| `whitelist_set` | `enabled`=`true`\|`false` | `json_set.sh top whitelist_mode <v>` | 见 §2.3 |
| `auth_required_set` | `enabled`=`true`\|`false` | `json_set.sh top auth_required <v>` | **仅本机 loopback**;远程调用 → `500 {"ok":false,"error":"forbidden","detail":"this action is loopback-only (use the on-device KSU WebUI)"}` |
| `global_shaper_set` | `enabled` 同 `rule_sqm`。开启时 `rate_down`、`rate_up` 可填 `"0"`、`<n>kbit` 或 `<n>mbit`，至少一项非零，每个非零值均须达到 64 kbit/s。 | 按静态基准、自动调速和温控约束执行。开启时缺少热点接口或已知不支持 HTB 会失败。关闭时无可用接口则保存设置并返回 `pending_sync`，待热点开启后同步。 | `status=verified` 表示回读通过，`applied` 表示已下发但回读未完成。结合 `steps.down`、`steps.up` 查看各方向结果。实时已核实速率见 §3.2。 |
| `flywheel_exclude_set` | 见 §5.4 | | |
| `clsact_mode_set` | `mode`=`auto`\|`on`\|`off` | 见 §11.3 | v5.18 |
| `alert_config_set` | 见 §6.3 | | |

## 9. 热点控制

### 9.1 GET `/api/iface_info` — 热点接口与本机地址

- 每次请求都执行 `sh bin/device_detect.sh iface`(10s 超时)取接口名;取不到则用 devices.json 里任一设备的 `iface`;
  再用 Go `net.InterfaceByName` 取该接口第一个 RFC1918 IPv4。

```json
{ "iface": "ap0", "ip": "192.168.43.1", "gateway": "192.168.43.1", "network": "192.168.43.1/24" }
```

- 所有字段 omitempty;`gateway` 恒等于 `ip`(AP 模式下本机即网关)。远程访问 URL = `https://<ip>:8443`。

### 9.2 热点 action

| action | params | 执行 | 返回 |
|---|---|---|---|
| `hotspot_start` | — | **异步**:`setsid sh bin/hotspot_autostart.sh start-now`,输出追加到 `$HNC/logs/cleanup_async.log`,立即返回 | detail `"已触发启动,正在后台拉起热点(请稍候)"`;真实结果请轮询 `/api/live.hotspot_active` |
| `hotspot_stop` | — | 同步 `hotspot_autostart.sh stop`(30s 超时) | detail `"hotspot stopped"`;失败 error `"hotspot stop failed"` |
| `hotspot_save` | 全部可选:`ssid`(1–32 **字节** UTF-8,无 <0x20 控制字符)、`password`(8–63 字节 UTF-8,无控制字符)、`delay_sec`(0–3600 整数)、`autostart`(`true`/`false`) | 对每个非空字段依次 `json_set.sh top hotspot_ssid\|hotspot_pass\|hotspot_delay\|hotspot_auto <v>`;**只写 rules.json,不重启热点** | detail `"config saved"`;任一写失败即返回 `save ssid/pass/delay/autostart failed`(之前的字段已写入,非事务) |
| `hotspot_iface_set` | `iface`:空或 `auto` = 自动;否则 ≤15 字符 `[A-Za-z0-9_.-]` | `json_set.sh top hotspot_iface <iface或空>` | detail `"hotspot iface set to auto"` / `"preferred hotspot iface set to <x>"` |

### 9.2a WebUI 访问白名单(v5.22)

| action | params | 执行 | 返回 |
|---|---|---|---|
| `webui_access_set` | `mode`:`all` \| `allowlist` \| `local_only`;`macs`(可选):逗号/空白分隔的 MAC 或 IP(v4/v6),≤32 条,MAC 统一小写冒号格式;省略 `macs` = 保留现有列表,传空串 = 清空 | 写 `data/webui_access.json`(单行 JSON, 0600)→ `bin/webui_guard.sh apply`(filter/INPUT 链 `HNC_WEBUI`,v4+v6,非放行客户端 TCP RST);httpd 同时按同一配置在 HTTP 层拒绝(403 + `Connection: close`) | 成功 detail `"webui access mode=<m> entries=<n>; WEBUI_GUARD=applied …"`;防火墙失败仍 `ok:true`,detail 含 `firewall apply failed, HTTP-level guard active`;非法 mode/条目 400 `bad params`;**远程请求**提交 `local_only`,或 `allowlist` 不含请求者自身 IP/MAC(邻居表反查)→ **409** `error:"self_lockout"`,detail 写明请求者 ip/mac(UI 可据此提示"把本机加入列表") |

- 请求源 IP 由服务端从连接注入(参数 `_client_ip` 由服务端覆盖,客户端传了也无效)。loopback(KSU WebUI / 本机浏览器)永远放行,也不受自锁检查限制。
- `/api/config` 新字段 `webui_access`:`{"mode":"all","macs":[],"port":8443,"firewall":"applied mode=all entries=0 v4=ok v6=ok ts=…"}`(`firewall` 为 `run/webui_guard.state` 首行,未跑过为空串)。
- 任何模式下,防火墙都拒绝来自蜂窝上行口(`rmnet+`/`ccmni+`/`wwan+`/`seth_+`/`sipa_eth+`)对 8443/8080/8444 的连接。
- 配置文件损坏 / mode 非法 → 两层都按 `local_only` 处理(fail-closed)。

- 热点状态本身没有单独的 GET 端点:用 `/api/live`(`hotspot_active/iface/hotspot_ip`)+ `/api/config`(`hotspot_*` 配置)。
- 空字符串参数一律视为"不修改";无法通过 `hotspot_save` 把 SSID/密码清空。

## 10. 远程访问 / 配对 / 授权设备

### 10.1 配对流程总览

```
本机 WebUI(loopback)                                   远程浏览器(https://<热点IP>:8443)
  │ POST /api/action {action:"pair_new"}                    │
  │   → sh bin/pair_gen.sh → 写 run/pair_pending            │
  │ ← detail = {"ok":true,"pin":"123456",…,"valid_sec":120} │
  │ 在屏幕上显示 PIN(及 /pair?prefill=PIN 快捷链接)       │ GET /  → 数据接口 401 → 跳 /pair
  │ 配对结果:设计上可 ksu.exec 读 run/pair_success.<sid>;  │ GET /pair(PIN 输入页)
  │   当前 index.html 未读取,靠刷新 /api/tokens 看到新设备 │
  │                                                          │ POST /api/pair/verify  pin=123456
  │                                                          │ ← 302 Location: /  + Set-Cookie: hnc_token=…
  │ 看到 pair_success.<sid>(token_id/label/时间)            │ 之后所有 /api/* 带 cookie
```

- `run/pair_pending`:三行 `PIN(6 位数字)` / `session_id(8–64 位 base64url)` / `过期 unix 秒`;PIN 有效期 120s,一次性(验证成功即删除)。
- `run/pair_success.<session_id>`:三行 `TokenID` / `label` / `unix 秒`(0600,60 分钟后被 GC)。

### 10.2 GET `/pair`

- 公开,unauth 限流(20 req/s/IP)。仅 GET(其它方法 `405` 纯文本)。返回内嵌的 `web/pair.html`(`Cache-Control: no-store`)。

### 10.3 POST `/api/pair/verify`

- 公开,unauth 限流 + PIN 限流(§1.5)。
- 请求:`Content-Type: application/x-www-form-urlencoded`,body `pin=123456`(≤4 KiB)。**不需要** CSRF 头。
- 成功:`302 Location: /` + `Set-Cookie: hnc_token=<TokenID>.<Secret>; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict`。
  用 `fetch(..., {redirect:'manual'})` 时表现为 `type==='opaqueredirect'`(status 0)。
- 失败(均为 JSON):

| 状态 | body | 场景 | 是否消耗名额 |
|---|---|---|---|
| 405 | 纯文本 `method not allowed` | 非 POST | 否 |
| 429 | `{"error":"too many pin attempts","locked_for_sec":N}` + `Retry-After` | 已锁定 / 本次消费触发锁定 / (v5.11)全局超额 | — |
| 400 | `{"error":"bad form"}` | 表单解析失败 | 否 |
| 400 | `{"error":"bad pin format","attempts_remaining":N}` | 不是 6 位数字 | 是 |
| 400 | `{"error":"no active pairing"}` | 没有 pair_pending | 否 |
| 400 | `{"error":"malformed pair_pending (…)"}` | pending 文件损坏 | 否 |
| 410 | `{"error":"pairing expired"}` | PIN 过期(顺手删除 pending) | 否 |
| 400 | `{"error":"wrong pin","attempts_remaining":N}` | PIN 错 | 是 |
| 500 | `{"error":"token issue failed"}` | 写 tokens 失败 | — |

  `attempts_remaining` = 本 60s 窗口内还能真比对的次数(每 IP 每窗口最多 4 次,第 5 次直接 429 锁 10 分钟)。

### 10.4 GET `/api/whoami` — 当前 cookie 身份

- 需鉴权。仅对 cookie 身份有效;本机 secret 调用没有 token → `401 {"error":"not authenticated"}`。

```json
{ "token_id": "Ab3dE_9x", "session_label": "Chrome on Android", "ip_hint": "192.168.43.23", "created": 1790000000, "last_seen": 1790003600 }
```

- `token_id` 只回前 8 位;`session_label` 由配对时 User-Agent 推断(`<Chrome|Edge|Firefox|Safari|Browser> on <iPhone|iPad|Android|Windows|Mac|Linux|Unknown>`)。

### 10.5 GET `/api/tokens` — 已授权远程设备列表

- 需鉴权。读内存快照(last_seen 实时)。只列未撤销的 token;顺序不固定(map 遍历)。

```json
{
  "version": 1,
  "tokens": [
    { "token_id": "Ab3dE_9xQ1w", "label": "Chrome on Android", "ip_hint": "192.168.43.23", "created": 1790000000, "last_seen": 1790003600 }
  ]
}
```

- 这里的 `token_id` 是**完整 11 位 TokenID**(撤销时要传它);`revoked` 字段恒省略。

### 10.6 撤销 / 登出

| 方式 | 说明 |
|---|---|
| action `pair_revoke`,params `token`=TokenID(`^[A-Za-z0-9_-]{8,256}$`) | **仅本机 loopback**。按 ID 撤销并写盘。ID 不存在时保持幂等。写盘出错返回 `ok:false` 和 `revoke_persist_failed`。 |
| POST `/api/logout` | 自行核验 Cookie，非 POST 返回 405，跨站表单返回 403。登出只撤销核验过的会话。撤销成功或会话已失效时清 Cookie 并返回 `200 {"ok":true}`。 |
| shell CLI | `json_set.sh token_revoke <id>` / `token_revoke_all` 追加 `run/token_revoke.request`(每行一个 TokenID 或 `ALL`),httpd 在下一个请求鉴权前/60s 轮询/启动时消费 |
| 过期 | `last_seen` 超 14 天拒绝鉴权;超 30 天(或撤销后 16 天)被 prune 物理删除(每日 + `run/httpd_prune_request` 标记触发) |

CLI 撤销队列未能确认时，其他远程会话也可能暂收 503。不会因为这次拒绝而清除 Cookie。恢复存储后由保存循环重试，后续请求或定时巡检再消费待处理队列。\n\n登出有两种 503 回执，均返回 `ok:false`。`session_unavailable` 表示暂时无法核验，浏览器保留 Cookie 并允许重试。`revoke_persist_failed` 表示内存中已停用但未确认持久化，浏览器清 Cookie，暂停轮询并提示重启风险。请在本机检查存储、重试撤销并确认重启后仍生效。重试落盘时浏览器登出只匹配原 ID、签发时间及散列，管理员按 ID 撤销保持原有范围。

### 10.7 远程访问开关与 PIN 生成(action)

| action | params | 说明 |
|---|---|---|
| `remote_enabled_set` | `enabled`=`true`\|`false` | **仅本机 loopback**。`json_set.sh top remote_enabled <v>`;watchdog 约 60s 内拉起/关闭 8443。detail `"remote access enabled · 约 1 分钟内远程 URL 可访问"` / `"remote access disabled · 约 1 分钟内 :8443 关闭"` |
| `pair_new` | — | `sh bin/pair_gen.sh`;detail 是 JSON **字符串**:`{"ok":true,"pin":"123456","session_id":"q1W2e3R4t5Y6","expiry":1790000120,"valid_sec":120}`(前端需 `JSON.parse(detail)`);脚本非 0 退出 → `500 {"ok":false,"error":"pair_gen failed","detail":"<脚本输出>"}` |
| `pair_revoke` | 见 10.6 | |

## 11. 诊断 / 维护 / 导出

### 11.1 GET `/api/offload_status` 共享加速采样

只读接口。后台优先复用当前热点 90 秒内的守护样本，必要时另行采样。无有效缓存或接口换代时返回 `PENDING`，热点关闭时返回 `NOHOTSPOT`。

```json
{ "active": false, "detail": "PENDING", "offload_guard": null, "sample_available": false, "sample_reason": "not_sampled" }
```

只有采样可用且 `detail="ACTIVE"` 时才返回 `active=true`。若 `sample_available=false`，请查看 `sample_reason`。仅凭系统开关或硬件节点无法判断流量走向。

### 11.2 GET `/api/sla` — 运行健康计数器

全部读 `$HNC/run/` 下的文件,缺失/非数字的字段为 `null`(不编造):

```json
{
  "generated_at": 1790000000,
  "dpid_restart_count": 12,             // run/dpid.start_count
  "dpid_crash_recent": 0,               // run/dpid.crashflag 的非空行数
  "dpid_guard_heartbeat_age_s": 1,      // now - run/dpid_guard.heartbeat
  "watchdog_full_restore_count": 3,     // run/watchdog_full_restore.count
  "tc_repair_fail_count": 0,            // run/tc_repair_fail_count
  "uplink_fail_count": null,            // run/uplink_fail_count
  "json_legacy_fallback_count": null,   // run/json_legacy_fallback.count
  "qos_fallback_active": false,         // run/tc_qos_fallback 是否存在
  "uplink_unsupported": false           // run/uplink_unsupported 是否存在
}
```

### 11.3 共享加速与 clsact BPF

| action | params | 执行 | 返回 |
|---|---|---|---|
| `clsact_check` | 无 | 在当前热点接口检查队列、双向挂钩和映射 | 外层 `ok` 表示查询成功。解析 `detail` 内的 JSON，查看 `ok`、`egress_filter` 和 `egress_degraded` 等字段 |
| `clsact_repair` | 无 | 请求守护脚本修复，再读回双向挂钩和映射 | 读回成功时 `status="verified"`，仅确认入口时 `status="partial"` |
| `clsact_mode_set` | `mode` 取 `auto`、`on` 或 `off` | 写入并读回 `rules.json` 的 `clsact_bpf_mode`，然后执行 `sh ./bin/hnc_offload_guard.sh apply` | `steps.config` 确认配置，`steps.runtime` 报告运行结果。非法模式返回 `bad params` |

`clsact_mode_set` 读回配置后返回 `steps.config="verified"`。脚本输出上限为 4096 字节，最后一行非空内容须为完整的状态 JSON。`fallback_active` 必须为布尔值，缺失或为 `null` 时运行状态待同步。

- `status="applied"` 表示设置已下发。实际限速效果还需结合命中统计判断。
- `status="partial"` 表示只完成部分操作。例如自动模式探测失败、请求干预后慢路径或双向挂载未核验、硬件开关不可用或操作失败。前两种结果的 `ok` 均为 `true`，`detail` 保留状态 JSON 字符串。
- 脚本失败、输出超限、回执无效或模式不一致时，返回 HTTP 500、`ok=false`、`status="pending_sync"` 和 `steps.runtime="pending"`。已核验的配置仍然保留。

`auto` 按有效策略和采样结果决定是否干预。热点开启时，`on` 主动请求慢路径并尝试挂载 clsact。`off` 撤销此前的干预。维护期间若发现系统共享加速开关 `tether_offload_disabled` 被外部改为 `0` 或未设置（`null`），守护脚本会先更新恢复记录，再重新写入 `1`。暂停或关闭时按最新记录归还。写入或归还后若未能读回当前值，`tether_setting_known=false`，不能根据 `tether_offload_disabled` 推断系统开关状态。

### 11.4 维护 action

`selfcheck_run` 返回的 `firewall` 分区中，`tproxy_coexist` 项分开报告代理的 53 端口规则与 HNC 的 DNS 接管状态。只有控制器确认 `yield_tproxy`、规则核验通过且无待清理项时才提示已礼让。代理后启动时，若控制器仍为 `active`，自检会报告接管中。`GET /api/selfcheck` 返回上次自检的快照。

| action | 执行 | 返回 |
|---|---|---|
| `cleanup_rules` | `sh bin/cleanup.sh rules`(同步,60s 超时) | `{"ok":true}` |
| `cleanup_all` | **异步** `bin/cleanup.sh safe_release` | `"已提交释放请求，清理失败时不会自动重启"` |
| `restart_service` | **异步** `bin/cleanup.sh restart` | `"已提交重启请求，清理失败时不会自动重启"` |
| `refresh` | 写刷新请求并等待同标识回执 | 本次扫描确认后返回 `verified`。只读后备成功返回 `partial`，尚未确认返回 `pending_sync`，提交失败返回 `failed` |
| `self_attrib_purge` | 见 §5.4 | |

设备页仅在 `status=verified`、`steps.scan=verified` 且列表回读成功后提示已刷新。等待回执时 `steps.scan=pending`，用 `steps.fallback` 区分后备邻居表读取成功（`verified`）、读取失败（`failed`）和未启用或暂不可用（`skipped`）。读取后备成功只表示获得部分信息，返回 HTTP 200 和 `ok=true`。其余等待状态返回 HTTP 202 和 `ok=false`。提交失败时 `steps.scan=failed`。未确认时可选的 `observed_at` 为原名单中真实设备最近一次有效的 `last_seen`，单位为 Unix 秒，缺失时不以文件修改时间替代。

`cleanup_all` 与 `restart_service` 的 `ok=true` 只确认已提交请求。两者都先停止 HTTPD 和看门狗，清理通过核验且未暂停时才重新启动服务。期间 8444/8443 可能不可用，可用 `/api/health` 检查连接。若服务持续不可用，请在本机查看 `$HNC/logs/service.log`，排除错误后重试清理。

### 11.5 POST `/api/export` — 打包诊断数据

发送单个 JSON 对象，字段均可选。请求需要 `X-HNC-CSRF: 1`，正文最多 16 KiB。

```json
{ "from": 1789996400, "to": 1790000000, "notes": ["用户描述…"] }
```

- 起止时间为 Unix 秒。省略 `to` 或填 0 表示现在，省略 `from` 或填 0 表示结束前一小时。起止颠倒时自动交换。正文格式错误、参数类型错误或跨度超过 86400 秒均返回 400。
- `stats` 和 `self_attrib` 仅收录采样秒 `t` 在闭区间 `[from, to]` 内的原始记录。程序按 UTC 日和本地日查找候选文件，再逐行筛选。清单将这些轨道标作 `scope=timestamp`，按实际入包内容统计文件数和字节数。无法解析或缺少时间戳的行单列在 `skipped_rows`，值为 0 时省略。
- 设备信息取自打包时刻。可用的 DPI 状态、IP 应用映射和 DPI 规则作为当前快照附带，轨道标作 `scope=snapshot`。
- 成功后返回可下载的唯一文件名、包大小、链接以及与包内 `manifest.json` 相同的 v3 清单。下例节选部分字段。

```json
{
  "status": "ok",
  "name": "hnc-export-20260923-120000-BJ5W7QRYW5GN6J5Y3RYH62SURU.zip",
  "size_bytes": 482133,
  "download_url": "/api/exports/hnc-export-20260923-120000-BJ5W7QRYW5GN6J5Y3RYH62SURU.zip",
  "manifest": {
    "schema_version": "3",
    "time_range": {"from": 1789996400, "to": 1790000000},
    "tracks": {
      "stats": {"scope": "timestamp", "included": true, "file_count": 1, "bytes_total": 381, "skipped_rows": 2},
      "dpi_state": {"scope": "snapshot", "included": true, "file_count": 1, "bytes_total": 1234}
    }
  }
}
```

已有导出在运行时返回 409，写入频率超限返回 429。导出目录最多保留 10 份、合计 128 MiB。本次产物优先保留，其余按修改时间从新到旧保留。发布不覆盖已有文件。写入失败、单包超额或清理后无法重新打开并核对 ZIP 目录时返回 500。

### 11.6 GET `/api/exports` / GET `/api/exports/<name>.zip`

- 列表字段为 `exports`，每项含 `name`、`size`、`modified`、`download_url`。目录不存在时返回空数组。按文件名降序排列，同秒导出的先后顺序以各自的回执为准。
- 下载请直接使用 `download_url`。无效名称返回 400，文件不存在返回 404。ZIP 以附件形式发送，支持 Range。管理器可将已导出文件复制到 `/sdcard/Download/`。

### 11.7 GET / POST `/api/backup` — 配置保险箱

- 在线恢复告警或设备策略配置时，若本机有尚未落盘的计量起点，将其随配置一并提交。无法保存起点时本次事务不提交。`limit_ctl_state.json` 是本机账本，禁止随备份迁移，回执的导入文件清单也不会列出它。

- GET 返回受管配置的 JSON 快照。清单含 `files`、`file_count`、`file_sha256` 和 `sha256`。使用 `?download=1` 时，同一响应还在 `X-HNC-Backup-Count` 和 `X-HNC-Backup-SHA256` 中返回这份快照的文件数和摘要。清单摘要按文件名排序计算，覆盖文件名和各自规范化后的 JSON 内容。
- 导出先检查最终文件的内容和包内的队列冲突。配置无效时，GET 返回 HTTP 500 和错误信息，不附带下载文件。恢复仍会针对目标设备上的现有设置和热点状态重新检查。
- POST 恢复仅限本机，也可使用 `/api/restore`。发送原始快照正文并带上 JSON 类型及 CSRF 请求头。客户端可另行解析预览，但必须保留数字的原始拼法，例如 `8.50`。摘要不匹配时返回 400，保留原配置。
- 如果备份中的 `mac_aliases.json` 与本机设备合并归档或用量移交账本冲突，恢复在覆盖配置前返回 HTTP 409。已拆分的绑定需要使用拆分后的备份。别名本身无法还原旧用量和策略。导出和恢复也会按运行时规则校验 `dns_takeover.json` 与 `rmac_policy.json`。
- 普通配置和清单共用 4 MiB 预算，普通单文件默认限 512 KiB。应用限速文件限 1 MiB，WebUI 名单限 16 KiB，智能护航与后台更新限幅文件各限 128 KiB。`startup_fp.json` 和 `dpi_fp_prototypes.json` 各自另有 4 MiB，整包最多 12 MiB、64 个文件。恢复先检查实际落盘大小。学习模型按紧凑 JSON 保存，其他文件在缩进后超限时保留紧凑格式。

### 11.8 GET `/api/health_check` — 配置体检与修复

`items` 中的 `tmpfs_config` 卡片在 `metrics.json_bad_files` 列出异常文件，`metrics.json_repairable_files` 标明可从同名备份恢复的子集。只有后者非空时才提供 `json_doctor_repair` 操作。规则、设备备注、模板和远程会话文件支持从备份修复。设备快照、限速策略及应用限速配置只检测。

向 `/api/action` 发送 `{"action":"json_doctor_repair"}`。操作会重新核对可用备份，并在执行后读盘复查。`json_repair.repaired_count` 给出修复数量，`json_repair.remaining_files` 列出剩余异常。部分恢复、缺少可用备份和修复失败会返回非成功状态，调用方仍应读取上述字段。

## 12. 系统信息 / 能力 / 版本

### 12.1 GET `/api/health` — 探活(公开)

```json
{ "status": "ok", "version": "v6.5.0-rc.4", "version_code": "6049304", "watchdog_passive": false, "rollback": null }
```

- 公开;本机即使没有 secret 也可访问(watchdog 靠它判活)。`watchdog_passive` = `run/watchdog_passive.marker` 存在(watchdog 连续自检失败进入被动模式)。
- `version` 与 `version_code` 为服务实际运行的版本与字符串版本码。启动保护使用旧快照时，可能与管理器已安装版本不同。`rollback` 为回退记录或 `null`。聚合首屏另读探活回执，重启请求被接收后仍需等待服务重新就绪。

### 12.2 GET `/api/capabilities` — 内核/tc 能力探测结果

- 读取 `bin/capability_probe.sh` 生成的 `$HNC/run/capabilities.json`。版本化结果须为 schema 2，探测已完成，热点接口与 ifindex 匹配，生成时间在本次启动内且不足 6 小时。失效时返回 `available=false`，按未知能力处理。兼容旧版无 schema 的布尔表。
- 可用时返回 `available=true` 和 `capabilities`。不可用时 HTTP 状态仍为 200，返回 `available=false`、`error` 和 `reason`。界面按 `not_active`、`pending`、`stale`、`unconfirmed` 区分未开热点、探测中、结果过期或换口、尚未确认。
- `qdisc_caps` 是队列快照或 `null`。使用前先确认能力可用。新探测在两份记录写入相同的 `probe_id`。只有 `qdisc_probe=done`、标识与选中队列一致时才展示该轮队列。超时不沿用旧队列。
- 刷新能力只读。手动重测向 `POST /api/action` 提交 `{"action":"selfcheck_run","params":{"reprobe":"1"}}`。自检报告 `shaping` 下的 `cap_probe.refresh` 可能为 `fresh`、`partial`、`cached` 或 `unconfirmed`。仅当热点未切换、标识一致且为 `fresh` 时确认本轮完整读回。手动重测使用临时接口，不主动加载内核模块。并行自检忙时返回 HTTP 409。
- 常用字段(均为 bool,除注明外):`tc_htb`、`tc_netem`、`tc_fq_codel`、`tc_cake`、`sqm_supported`、`sqm_recommended_mode`(string)、`tc_ingress_supported`、`tc_clsact_supported`、
  `tc_u32_supported`、`tc_flower_supported`、`tc_matchall`、`tc_police_supported`、`tc_mirred`、`ifb_supported`、`uplink_supported`、`uplink_police_supported`、
  `downlink_mode`/`uplink_mode`/`delay_mode`/`tc_qos_mode`(string)、`qos_fallback_required`、`tc_binary`/`tc_binary_source`/`tc_version`(string)、`generated_at`(number)、
  各 `*_error`(string,失败原因),以及 fork/launcher 相关 `c_fork_supported`、`go_fork_supported`、`selected_launcher`、`dpid_version` 等。
- 能力缺失时交由实际下发与读回确认。单台限上行可使用 `uplink_police_supported` 兜底，完整排队和全局上行依赖 IFB。探测支持某项能力不能证明流量实际经由该队列，仍需核验规则、字节增量和接收端速率。

### 12.3 GET `/api/metrics`

固定返回(本构建没有埋点计数器,诚实上报):

```json
{ "instrumented": false, "mode": "live-read", "backend_version": "v5.10.0", "compat": "hotfix16.8-live-api" }
```

## 13. 静态页面路由

| 路径 | 公开 | 内容 |
|---|---|---|
| `/` | 是 | 远程(非 loopback)或 loopback 但 UA 像完整浏览器 → 内嵌 `web/app.html`(远程 SPA);loopback 且 UA 为空/含 `wv)`/不像浏览器 → 磁盘 `模块目录/webroot/index.html`(KSU 版,首次读后缓存到进程退出),读不到回退 app.html。带与全局相同的 CSP。仅精确路径 `/`,其它未注册路径走 404/401 |
| `/static/app.js` | 是 | 内嵌 `web/app.js`(`application/javascript`) |
| `/static/style.css` | 是 | 内嵌 `web/style.css`(`text/css`);其它 `/static/*` → 404 |
| `/pair` | 是 | 内嵌 `web/pair.html`(见 §10.2) |
| `/changelog.html` | 是 | 磁盘 `模块目录/webroot/changelog.html`(每次读盘),缺失 404 |
| `/json-health.html` | 是 | 磁盘 `模块目录/webroot/json-health.html`,缺失 404 |

- 静态资源无 ETag/缓存头控制(内嵌文件随二进制更新)。新前端若想被 httpd 托管,需要改 `embed.go` 与 `serveStatic` 的白名单(当前只认两个文件名)。

## 14. /api/action 全部 action 一览

### 14.1 请求 / 响应格式

```
POST /api/action
Content-Type: application/json          ← 必须以 application/json 开头,否则 415
X-HNC-CSRF: 1                           ← 必须,否则 400
(本机)X-HNC-Local-Admin: <64 hex>      ← 或远程 cookie hnc_token

{"action":"rule_set","params":{"mac":"aa:bb:cc:dd:ee:01","rate_down":"10mbit","rate_up":"2mbit"}}
```

- body ≤16 KiB;**`DisallowUnknownFields`**:顶层只能有 `action` 和 `params`,多一个键就 `400 bad json`。
- `params` 是 `map[string]string`:**所有值必须是 JSON 字符串**(数字/布尔要先 `String()`),否则 `400 bad json`。`params` 可省略。
- 检查顺序:方法(非 POST → `405` 纯文本)→ Content-Type → CSRF 头 → 身份(context 无 token 且不是"无 Origin/Referer 的 loopback" → `401 {"ok":false,"error":"auth required for write"}`)→
  解码 → 写频率(60/分钟/身份)→ 获取全局 `actionMu`(串行)→ 分发 → 写 `logs/audit.log`。
- 响应恒为 `{"ok":true,"detail"?:"…"}` 或 `{"ok":false,"error":"…","detail"?:"…"}`。

HTTP 状态码映射(`ok:false` 时):

| error | 状态 |
|---|---|
| `unknown action`、`bad params`、`protected mac`、`invalid mac`、`invalid rate`、`bad json`、`csrf header missing` | 400 |
| `auth required for write` | 401 |
| `content-type must be application/json` | 415 |
| `write rate limited (60/min)` | 429 |
| **其它一切**(`forbidden`、`unsupported`、`apply failed`、`write failed`、`read failed`、`hotspot not active`、`no hotspot iface` …) | 500 |

> 客户端超时建议 ≥15s:串行锁 + 脚本最长 10s(cleanup 60s、hotspot/dpi_rebind 30s)。连接被 60s WriteTimeout 切断时,脚本仍在后台完成,前端应在失败后刷新状态收敛。

### 14.2 常用动作

| # | action | 分组 | 关键 params | 仅本机 | 旧 KSU 前端 | 远程 SPA |
|---|---|---|---|---|---|---|
| 1 | `rule_set` | 设备 §2.3 | mac, rate_down?, rate_up? | | ✓ | ✓ |
| 2 | `rule_clear` | 设备 | mac | | ✓ | ✓ |
| 3 | `template_apply` | 设备 | 同 rule_set | | ✗ | ✗ |
| 4 | `bl_add` | 设备 | mac | | ✓ | ✓ |
| 5 | `bl_del` | 设备 | mac | | ✓ | ✓ |
| 6 | `delay_set` | 设备 | mac, delay_ms, jitter_ms, loss_pct | | ✓ | ✓ |
| 7 | `delay_clear` | 设备 | mac | | ✓ | ✓ |
| 8 | `rule_sqm` | 设备 | mac, enabled | | ✓ | ✓ |
| 9 | `device_rename` | 设备 | mac, name | | ✓ | ✓ |
| 10 | `whitelist_set` | 设备/设置 | enabled | | ✓ | |
| 11 | `refresh` | 设备 | — | | ✓ | |
| 12 | `cleanup_rules` | 维护 §11.4 | — | | ✓ | |
| 13 | `cleanup_offline_devices` | 设备 | targets, revision, include_rules? | | ✓ | |
| 14 | `cleanup_all` | 维护 | — | | ✓ | |
| 15 | `restart_service` | 维护 | — | | ✓ | |
| 16 | `app_limit_set` | 应用 §5.3 | mac, app_id, down_mbps | | ✓ | ✓ |
| 17 | `app_limit_clear` | 应用 | mac, app_id? | | ✓ | ✓ |
| 18 | `candidate_promote` | DPI §5.4 | apex | | ✓ | |
| 19 | `candidate_reject` | DPI | apex | | ✓ | |
| 20 | `flywheel_exclude_set` | DPI/设置 | op, pkg | | ✓ | |
| 21 | `dpi_rebind` | DPI | iface? | | ✓ | |
| 22 | `self_attrib_purge` | DPI | — | | ✓ | |
| 23 | `alert_mark_seen` | 告警 §6.3 | ids | | ✓ | |
| 24 | `alert_mark_known` | 告警 | mac | | ✓ | |
| 25 | `alert_dismiss_all` | 告警 | — | | ✓ | |
| 26 | `alert_config_set` | 告警/设置 | section, enabled, … | | ✓ | |
| 27 | `global_shaper_set` | 设置 §8.2 | enabled, rate_down?, rate_up? | | ✓ | |
| 28 | `auth_required_set` | 设置 | enabled | ✓ | ✓ | |
| 29 | `hotspot_start` | 热点 §9.2 | — | | ✓ | |
| 30 | `hotspot_stop` | 热点 | — | | ✓ | |
| 31 | `hotspot_save` | 热点 | ssid?, password?, delay_sec?, autostart? | | ✓ | |
| 32 | `hotspot_iface_set` | 热点 | iface | | ✓ | |
| 33 | `remote_enabled_set` | 远程 §10.7 | enabled | ✓ | ✓ | |
| 34 | `pair_new` | 远程 | — | | ✓ | |
| 35 | `pair_revoke` | 远程 | token | ✓ | ✓ | |
| 35a | `webui_access_set` | 远程 v5.22 | mode, macs? | | ✓ | 远程请求不得锁住自己(409 `self_lockout`) |
| 36 | `clsact_check` | 诊断 §11.3 | — | | ✓ | |
| 37 | `clsact_repair` | 诊断 | — | | ✓ | |
| 38 | `clsact_mode_set` | 设置 §11.3 | mode | | ✓ | |

布尔参数写法差异(照抄即可):`whitelist_set` / `auth_required_set` / `remote_enabled_set` / `alert_config_set.enabled` / `hotspot_save.autostart`
**只认** `"true"`/`"false"`;`rule_sqm` / `global_shaper_set` 认 `true/1/on/yes/false/0/off/no/""`;离线清理的 `include_rules` 接受 `"0"`、`"false"`、`"1"`、`"true"`，省略时不撤销。

MAC 参数写法差异:`rule_set/rule_clear/bl_add/bl_del/delay_set/delay_clear/rule_sqm/template_apply` **只收小写冒号**;
`device_rename/app_limit_*/alert_mark_known` 收大小写、冒号或短横线。新前端统一发**小写冒号**最省事。

## 15. 前端调用约定

后端对两类前端提供**同一套** API,区别只在传输通道与鉴权头:

| | 通道 A:本机 KSU/SukiSU WebView | 通道 B:浏览器直连 |
|---|---|---|
| 页面来源 | 模块 `webroot/index.html`,WebView 以 `file://`(或管理器自有域)加载 | httpd `/` 返回的 `web/app.html` + `/static/app.js` |
| 目标地址 | `http://127.0.0.1:8444`(常量 `API_BASE`) | 同源 `https://<热点IP>:8443`(相对路径 `/api/...`) |
| 传输 | `window.ksu.exec("curl …", cbName)` 在 root shell 里跑 curl,stdout 回传 JSON。WebView 直接 `fetch` 会带 `Origin` → 中间件改走 cookie → 401,所以 KSU 环境**跳过 fetch 直接走桥** | `fetch(url, {credentials:'same-origin'})`、`EventSource('/api/events')` |
| 鉴权 | 请求头 `X-HNC-Local-Admin: <secret>`;secret 用 `ksu.exec('cat /data/local/hnc/run/local_admin.secret')` 读一次、校验 `/^[0-9a-fA-F]{64}$/` 后缓存在内存 | HttpOnly cookie `hnc_token`(配对后浏览器自动带) |
| CSRF | 写请求也要带 `X-HNC-CSRF: 1`(由 `/api/action` 与 requireMutation 检查,与身份无关);**不能**带 `Origin`/`Referer`(curl 默认不带) | 写请求带 `X-HNC-CSRF: 1` |
| 401 处理 | 说明 secret 未就绪/错误 → 提示,不要跳 `/pair` | 跳 `/pair` 走 PIN 配对 |
| 超时 | curl `--connect-timeout 1 --max-time 6`,外层 JS `withTimeout` 8s(GET)/ 9s(POST);桥回调 30s 兜底 | `AbortController` 4–15s |
| 串行 | 旧 UI 把所有 action 串成一个 Promise 队列(ksu.exec 会阻塞 UI 线程,且后端本来就串行) | 同设备同 action 去重 |
| 能力 | 可用 loopback-only action;可直接 `ksu.exec` 读 `run/pair_success.*` 等无 HTTP 端点的文件;不能 SSE、不能下载 zip | 不能调用 loopback-only action;可 SSE、可下载导出 |

**curl 命令模板**(通道 A,参数必须单引号转义,见 `sq()`):

```sh
# GET
curl -sS --connect-timeout 1 --max-time 6 -H 'X-HNC-Local-Admin: <secret>' -H 'Cache-Control: no-cache' 'http://127.0.0.1:8444/api/live'
# POST /api/action
curl -sS --connect-timeout 1 --max-time 6 -X POST -H 'Content-Type: application/json' -H 'X-HNC-CSRF: 1' \
     -H 'X-HNC-Local-Admin: <secret>' --data '{"action":"rule_clear","params":{"mac":"aa:bb:cc:dd:ee:01"}}' 'http://127.0.0.1:8444/api/action'
```

curl 退出码约定(旧 UI 的友好化):`7` / "connection refused" = httpd 未监听 8444;`28` / "timed out" = 后端无响应。
注意 `curl -sS` 在 HTTP 4xx/5xx 时**退出码仍为 0**,错误要从 JSON body(`ok:false` 或 `error`)判断。

### 15.1 旧前端 `webroot/index.html` 关键源码原样摘录

**框架检测 detectKsuLike** — `webroot/index.html` 第 5654–5661 行:

```js
  const HNC = '/data/local/hnc';
  let __kcb = 0;
  let __ksuFramework = null;

  function detectKsuLike() {
    if (typeof window.ksu !== 'undefined' && typeof window.ksu.exec === 'function') return 'ksu';
    return null;
  }
```

**ksu.exec 唯一入口 __hncKsuExecRaw + kexec(退出码友好化)** — `webroot/index.html` 第 5663–5759 行:

```js
  /* rc30.12.29 (P1.8): __hncKsuExecRaw — 全 codebase 唯一直接 touch ksu.exec callback API 的地方.
   * 任何对 ksu.exec 调用风格的修改 (回调签名、Promise 化、SDK 升级等) 只改这一个函数.
   * hf2 修过的 callback signature bug 之所以发生, 就是因为 ksu.exec 调用散在 kexec()
   * 和 __hncLoadLocalAdminSecret() 两处, 同文件 200 行外有正确写法却没参照.
   *
   * 入参: cmd 是要执行的 shell 命令, timeoutMs 默认 30000ms (callback 不触发兜底).
   * 出参: Promise< { exitCode, stdout, stderr, syncMs } >
   *       - exitCode: 数字, 0 = 成功. -1 = bridge 缺失/timeout/异常.
   *       - stdout/stderr: 字符串 (永远不是 undefined).
   *       - syncMs: window.ksu.exec(...) 同步返回耗时, 用于 profiling.
   * 不 reject, 一律 resolve, 调用方根据 exitCode 判断.
   */
  let __hncKsuRawCb = 0;
  function __hncKsuExecRaw(cmd, timeoutMs) {
    return new Promise(function(resolve) {
      if (typeof window.ksu === 'undefined' || typeof window.ksu.exec !== 'function') {
        resolve({ exitCode: -1, stdout: '', stderr: 'no ksu bridge', syncMs: 0 });
        return;
      }
      var cbName = '__hnc_ksu_raw_cb_' + (++__hncKsuRawCb);
      var done = false;
      var tStart = performance.now();
      var syncMs = 0;

      window[cbName] = function(exitCode, stdout, stderr) {
        if (done) return;
        done = true;
        try { delete window[cbName]; } catch (e) {}
        resolve({
          exitCode: parseInt(String(exitCode), 10),
          stdout: typeof stdout === 'string' ? stdout : String(stdout || ''),
          stderr: typeof stderr === 'string' ? stderr : String(stderr || ''),
          syncMs: syncMs
        });
      };
      var tm = setTimeout(function() {
        if (done) return;
        done = true;
        try { delete window[cbName]; } catch (e) {}
        resolve({ exitCode: -1, stdout: '', stderr: 'timeout', syncMs: syncMs });
      }, timeoutMs || 30000);
      try {
        window.ksu.exec(cmd, cbName);
        syncMs = Math.round(performance.now() - tStart);
      } catch (e) {
        if (done) return;
        done = true;
        clearTimeout(tm);
        try { delete window[cbName]; } catch (e2) {}
        resolve({ exitCode: -1, stdout: '', stderr: String(e), syncMs: 0 });
      }
    });
  }

  function kexec(cmd) {
    return new Promise((resolve, reject) => {
      if (__ksuFramework === null) __ksuFramework = detectKsuLike();
      if (!__ksuFramework) { reject(new Error('No KSU/Magisk WebUI detected')); return; }
      // rc3.1.25 · profiling: 记录每次 kexec 的同步阻塞时长 + 回调总时长
      // rc30.12.29 (P1.8): 改走 __hncKsuExecRaw 统一入口, profiling 由 raw 提供 syncMs
      if (!window.__kexec_log) window.__kexec_log = [];
      const _tStart = performance.now();
      const _key = (function(){
        const m = /\/api\/[a-zA-Z_]+/.exec(cmd);
        return m ? m[0] : cmd.slice(0, 40);
      })();

      __hncKsuExecRaw(cmd, 30000).then(function(r) {
        // rc3.1.32: profiling push 只在 __HNC_DEBUG 下做, 避免长跑下 __kexec_log 涨到几 MB
        if (window.__HNC_DEBUG) {
          try {
            window.__kexec_log.push({
              k: _key,
              sync: r.syncMs,
              cb: Math.round(performance.now() - _tStart)
            });
          } catch(_){}
        }
        if (r.exitCode === 0) {
          resolve(r.stdout);
        } else {
          // rc3.1.4: 友好化常见错误. curl exit 7 = connection refused,
          // 意味着 hnc_httpd 未监听 127.0.0.1:8444
          const raw = r.stderr || '';
          let msg;
          if (r.exitCode === 7 || /failed to connect|connection refused|port \d+ after/i.test(raw)) {
            msg = '后端未就绪 · hnc_httpd 未运行, 等 10s 或检查模块是否启用';
          } else if (r.exitCode === 28 || /timed out|timeout/i.test(raw)) {
            msg = '后端无响应 · 超时';
          } else {
            msg = 'exit=' + r.exitCode + (raw ? ' ' + raw.slice(0, 80) : '');
          }
          reject(new Error(msg));
        }
      });
    });
  }
```

**JS 层硬超时 withTimeout** — `webroot/index.html` 第 5767–5787 行:

```js
  function withTimeout(promise, ms, label) {
    return new Promise(function(resolve, reject) {
      var done = false;
      var timer = setTimeout(function() {
        if (done) return;
        done = true;
        reject(new Error((label || 'request') + ' JS timeout ' + ms + 'ms'));
      }, ms);
      Promise.resolve(promise).then(function(v) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(v);
      }, function(e) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        reject(e);
      });
    });
  }
```

**API_BASE 与 local_admin.secret 读取** — `webroot/index.html` 第 5801–5832 行:

```js
  const API_BASE = 'http://127.0.0.1:8444';

  /* rc30.12.14 · loopback 鉴权加固
   * service.sh 启动时生成 /data/local/hnc/run/local_admin.secret (mode 0600, owner root).
   * 普通 App 没 root 读不到. WebUI 通过 kexec (有 root) 读出来缓存在内存里, 注入到每个 curl.
   * 启动时读一次, 失败 (老 service.sh 没生成) 则保持 '', 后端会 fallback 到老行为.
   *
   * rc30.12.28-hf2 修过 (GPT 三审): 之前 ksu.exec 回调签名写错 (function(out) 拿到 exitCode
   * 而非 stdout), secret 被设为字符串 "0". 同文件 kexec() 有正确签名却没参照.
   *
   * rc30.12.29 (P1.8): 不再直接调 ksu.exec, 改走 __hncKsuExecRaw 统一入口.
   * callback signature 集中在 raw 里, 这里只关心 stdout 内容 + 64 hex 校验.
   */
  let __hncLocalAdminSecret = '';
  let __hncLocalAdminSecretLoaded = false;
  function __hncLoadLocalAdminSecret() {
    if (__hncLocalAdminSecretLoaded) return Promise.resolve(__hncLocalAdminSecret);
    __hncLocalAdminSecretLoaded = true;
    return __hncKsuExecRaw(
      'cat /data/local/hnc/run/local_admin.secret 2>/dev/null',
      1500
    ).then(function(r) {
      var s = (r.stdout || '').trim();
      // 校验: 64 字符 hex (service.sh /dev/urandom 32 字节 hex)
      if (r.exitCode === 0 && /^[0-9a-fA-F]{64}$/.test(s)) {
        __hncLocalAdminSecret = s;
      }
      return __hncLocalAdminSecret;
    });
  }
  // 启动时异步加载, 不阻塞渲染
  try { __hncLoadLocalAdminSecret(); } catch (e) {}
```

**业务错误统一抛出 validateApiObject** — `webroot/index.html` 第 5874–5881 行:

```js
  function validateApiObject(obj) {
    if (obj && typeof obj === 'object' && obj.ok === false) {
      const err = new Error(obj.error || 'api error');
      err.detail = obj.detail;
      throw err;
    }
    return obj || {};
  }
```

**fetch 通道 fetchJsonWithTimeout(非 KSU 环境)** — `webroot/index.html` 第 5883–5967 行:

```js
  async function fetchJsonWithTimeout(url, ms, label) {
    if (typeof fetch !== 'function') throw new Error('fetch unavailable');
    let ctrl = null;
    // rc30.12.28 修 P0: fetch 路径也注入 X-HNC-Local-Admin secret. 之前只有 bridge 路径注入,
    // 导致 KSU WebUI 在 rc30.12.18 默认拒绝中间件下永远 401 (fetch 优先, fetch 401 后 bridge
    // 也没被启用). 现在不论 transport, 只要 secret 在就注入.
    // 注意: __hncLocalAdminSecret 可能是空 (首屏 paint 前 secret 还没加载完).
    //       但因为 __hncLoadLocalAdminSecret() 在脚本顶部启动时就 fire, 大部分情况下
    //       第一次 fetch 时它已经回调完了; 没回调完就空着, fetch 401 后 bridge 路径会再 await.
    let headers = { 'Cache-Control': 'no-cache' };
    if (typeof __hncLocalAdminSecret === 'string' && __hncLocalAdminSecret) {
      headers['X-HNC-Local-Admin'] = __hncLocalAdminSecret;
    }
    let opts = { cache: 'no-store', headers: headers };
    try {
      if (typeof AbortController !== 'undefined') {
        ctrl = new AbortController();
        opts.signal = ctrl.signal;
      }
    } catch (_) { ctrl = null; opts = { cache: 'no-store', headers: headers }; }

    return new Promise(function(resolve, reject) {
      let done = false;
      const timer = setTimeout(function() {
        if (done) return;
        done = true;
        try { if (ctrl) ctrl.abort(); } catch (_) {}
        reject(new Error((label || 'fetch') + ' timeout ' + ms + 'ms'));
      }, ms || 1800);

      try {
        fetch(url, opts).then(function(resp) {
          if (done) return;
          if (!resp || !resp.ok) {
            // rc30.12.28: 收到 401 立即引导到配对页, 跟远程 web/app.js (line 609) 行为一致.
            // 之前本机 KSU WebUI 401 时只显示 toast, 用户无路可走.
            // 注意 KSU WebUI 是 file:// 加载, 直接 window.location.href='/pair' 不行,
            // 必须用 API_BASE + '/pair' 跳到 httpd 服务的配对页.
            //
            // rc30.12.28-hf2 (GPT 三审): KSU/SukiSU 本地 WebUI 不应跳 /pair.
            // /pair 是远程浏览器的 cookie 配对流程, 本地 KSU WebUI 应该用 root
            // secret bridge curl. 跳 /pair 会把用户引到错误的流程.
            // 现在: 只有非 KSU 环境 (远程浏览器, fetch 失败 + 无 cookie) 才跳.
            // KSU WebUI 实际上 fetch 路径已经被 apiGet 的 __hncIsKsuWebUI 短路了,
            // 这里几乎不会被命中, 但保留作为防御.
            var isKsu = (typeof window !== 'undefined' && 
                         typeof window.ksu !== 'undefined' && 
                         typeof window.ksu.exec === 'function');
            if (resp && resp.status === 401 && !isKsu) {
              try {
                var pairUrl = API_BASE + '/pair';
                var here = String(window.location.href || '');
                if (here.indexOf(pairUrl) !== 0) {
                  setTimeout(function(){
                    try { window.location.href = pairUrl; } catch (_) {}
                  }, 800);
                }
              } catch (_) {}
            }
            throw new Error('HTTP ' + (resp ? resp.status : 'no response'));
          }
          return resp.text();
        }).then(function(txt) {
          if (done) return;
          done = true;
          clearTimeout(timer);
          let obj = {};
          try { obj = txt ? JSON.parse(txt) : {}; }
          catch (e) { throw new Error('invalid JSON: ' + String(txt || '').slice(0, 80)); }
          __hncTransportMode = 'fetch';
          resolve(validateApiObject(obj));
        }).catch(function(e) {
          if (done) return;
          done = true;
          clearTimeout(timer);
          reject(e);
        });
      } catch (e) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        reject(e);
      }
    });
  }
```

**apiGet / apiGetSafe / apiAction(串行队列)/ apiActionOnce / apiPostJSON** — `webroot/index.html` 第 5971–6127 行:

```js
  async function apiGet(path, params) {
    let p = path.startsWith('/api') || path.startsWith('/') ? path : '/api/' + path;
    if (params && typeof params === 'object') {
      const qs = Object.keys(params).filter(k => params[k] !== undefined)
        .map(k => encodeURIComponent(k) + '=' + encodeURIComponent(params[k])).join('&');
      if (qs) p += '?' + qs;
    }
    const url = API_BASE + p;

    // rc30.12.28-hf2 (GPT 三审): KSU/SukiSU WebUI 强制 bridge-first, 跳过 fetch.
    // 理由:
    //   1. KSU WebView 加载源可能是 https://mui.kernelsu.org 之类的远程域,
    //      fetch 到 http://127.0.0.1:8444 会带 Origin header 触发 CORS preflight,
    //      或者至少让 authMiddleware 不再走 "无 Origin/Referer 的 loopback" 分支.
    //   2. authMiddleware 真正信任的是: isLoopbackRequest + Origin/Referer 为空 + 
    //      X-HNC-Local-Admin secret 校验通过. curl 命令没有浏览器 Origin,
    //      正好匹配这个安全模型.
    //   3. fetch 即使注入 secret, 浏览器自动加 Origin 后中间件不走 secret 分支,
    //      还是 cookie 鉴权失败 -> 401.
    // 所以 KSU 环境下: 跳过 fetch, 直接走 ksu.exec curl bridge.
    var __hncIsKsuWebUI = (typeof window !== 'undefined' && 
                          typeof window.ksu !== 'undefined' && 
                          typeof window.ksu.exec === 'function');

    // rc30.12.28: 在 fetch 之前先 await secret 加载完成. 之前只在 bridge 路径 await,
    // fetch 路径用空 secret 发请求 -> 401 (rc30.12.18 默认拒绝中间件下). 加载有缓存,
    // 第二次起立即返回, 不会变慢.
    try { await __hncLoadLocalAdminSecret(); } catch (e) {}

    // rc1.10 · first transport: browser fetch.
    // 这是异步 Web API，不会像 window.ksu.exec 那样同步卡死 UI 线程。
    // 一旦 bridge 已确认可用，后续请求直接走 bridge，避免每个接口先等 fetch 失败 1.8s。
    // rc30.12.28-hf2: KSU WebUI 直接跳过 fetch, 不浪费 1.8s 等超时.
    if (!__hncIsKsuWebUI && !__hncPreferBridgeTransport) {
      try {
        return await fetchJsonWithTimeout(url, 1800, 'FETCH ' + p);
      } catch (fetchErr) {
        try { window.__hnc_last_fetch_error = String((fetchErr && fetchErr.message) || fetchErr); } catch (_) {}
        if (!__hncAllowBridgeTransport) {
          throw new Error('HTTP fetch failed; KSU bridge auto disabled: ' + ((fetchErr && fetchErr.message) || fetchErr));
        }
      }
    }

    // rc1.10 · bridge transport is delayed/explicit.
    // 首屏 paint 后自动尝试一次；或者用户点击"强制桥接"后到这里。
    // rc30.12.14: 注入 X-HNC-Local-Admin header. 先 await 一次 secret 加载, 避免竞态.
    //            secret 没就绪 (老 service.sh 没生成) 时 adminH='', 后端 fallback 老 loopback bypass.
    // rc30.12.28: secret 现在已经在 apiGet 入口处 await 过, 这里调用是缓存命中, 立即返回.
    try { await __hncLoadLocalAdminSecret(); } catch (e) {}
    let adminH = '';
    if (__hncLocalAdminSecret) {
      adminH = "-H " + sq('X-HNC-Local-Admin: ' + __hncLocalAdminSecret) + " ";
    }
    const cmd = "curl -sS --connect-timeout 1 --max-time 6 " + adminH +
                "-H " + sq('Cache-Control: no-cache') + " " + sq(url);
    const raw = await withTimeout(kexec(cmd), 8000, 'GET ' + p);
    __hncTransportMode = 'bridge';
    if (!raw) return {};
    let obj;
    try { obj = JSON.parse(raw); }
    catch (e) { throw new Error('invalid JSON: ' + String(raw).slice(0, 80)); }
    return validateApiObject(obj);
  }

  function apiGetSafe(path, params, fallback, timeoutMs) {
    return withTimeout(apiGet(path, params), timeoutMs || 8000, 'GET ' + path)
      .catch(function(e) {
        try { dbg('apiGetSafe ' + path + ' failed: ' + (e && e.message || e), true); } catch (_) {}
        return fallback;
      });
  }

  const __apiActionInFlight = new Set();
  let __apiActionQueue = Promise.resolve();
  function apiActionKey(action, params) {
    params = params || {};
    return params.mac ? ('dev:' + String(params.mac)) : ('global:' + String(action || ''));
  }

  async function apiAction(action, params) {
    // KSU/SukiSU WebView 的 window.ksu.exec() 在部分环境会阻塞 UI 线程。
    // 写操作统一串行化，避免一次点击/批量操作同时堆多个 curl 导致卡顿和 tc/json 竞态。
    const run = () => apiActionOnce(action, params || {});
    const p = __apiActionQueue.catch(() => {}).then(run);
    __apiActionQueue = p.catch(() => {});
    return p;
  }

  async function apiActionOnce(action, params) {
    params = params || {};
    const actionKey = apiActionKey(action, params);
    if (__apiActionInFlight.has(actionKey)) {
      throw new Error('同一设备/操作正在执行,请稍后');
    }
    __apiActionInFlight.add(actionKey);
    try {
      // v5.1 修 P0-2: Go handleAction 期望 nested {action, params: {}}
      const body = { action: action, params: params };
      const json = JSON.stringify(body);
      // 不再做 1s/2s/4s 多次重试；后端未就绪时快速失败，避免点击限速卡住。
      // rc30.12.14: 注入 X-HNC-Local-Admin header. 先 await 一次 secret 加载 (内部有缓存,
      // 第二次起立即返回), 避免页面刚加载就调 apiAction 时 secret 还没读到导致 401.
      try { await __hncLoadLocalAdminSecret(); } catch (e) {}
      let adminH = '';
      if (__hncLocalAdminSecret) {
        adminH = "-H " + sq('X-HNC-Local-Admin: ' + __hncLocalAdminSecret) + " ";
      }
      const cmd = "curl -sS --connect-timeout 1 --max-time 6 -X POST " +
                  "-H " + sq('Content-Type: application/json') + " " +
                  "-H " + sq('X-HNC-CSRF: 1') + " " + adminH +
                  "--data " + sq(json) + " " +
                  sq(API_BASE + '/api/action');
      const raw = await withTimeout(kexec(cmd), 9000, 'ACTION ' + action);
      let obj;
      try { obj = JSON.parse(raw || '{}'); }
      catch (e) { throw new Error('invalid JSON response: ' + String(raw).slice(0, 80)); }
      if (!obj.ok) {
        const err = new Error(obj.error || 'action failed');
        err.detail = obj.detail;
        throw err;
      }
      try { if (typeof burstRefresh === 'function') burstRefresh(); } catch (e) {}
      return obj;
    } finally {
      __apiActionInFlight.delete(actionKey);
    }
  }

  // b-nav4 fix: 通用桥接 POST (给 /api/self/toggle、/api/export 等非 /api/action 端点).
  // 与 apiGet 同样 dual-mode: 非 KSU 走 fetch, KSU WebUI 走 ksu.exec curl 桥接.
  async function apiPostJSON(path, body) {
    const p = path.startsWith('/') ? path : '/api/' + path;
    const url = API_BASE + p;
    const json = JSON.stringify(body || {});
    try { await __hncLoadLocalAdminSecret(); } catch (e) {}
    const __isKsu = (typeof window !== 'undefined' && typeof window.ksu !== 'undefined' && typeof window.ksu.exec === 'function');
    if (!__isKsu) {
      const opts = {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-HNC-CSRF': '1' },
        body: json
      };
      if (__hncLocalAdminSecret) opts.headers['X-HNC-Local-Admin'] = __hncLocalAdminSecret;
      const resp = await fetch(url, opts);
      const raw = await resp.text();
      try { return JSON.parse(raw || '{}'); } catch (e) { throw new Error('invalid JSON: ' + String(raw).slice(0, 80)); }
    }
    let adminH = '';
    if (__hncLocalAdminSecret) adminH = "-H " + sq('X-HNC-Local-Admin: ' + __hncLocalAdminSecret) + " ";
    const cmd = "curl -sS --connect-timeout 1 --max-time 6 -X POST " +
                "-H " + sq('Content-Type: application/json') + " " +
                "-H " + sq('X-HNC-CSRF: 1') + " " + adminH +
                "--data " + sq(json) + " " + sq(url);
    const raw = await withTimeout(kexec(cmd), 9000, 'POST ' + p);
    try { return JSON.parse(raw || '{}'); } catch (e) { throw new Error('invalid JSON: ' + String(raw).slice(0, 80)); }
  }
```

**shell 单引号转义 sq** — `webroot/index.html` 第 6400–6400 行:

```js
  function sq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }   // shell quote
```


### 15.2 远程 SPA `daemon/hnc_httpd/web/app.js` 关键源码原样摘录

**401 → /pair 跳转 + fetchWithTimeout** — `daemon/hnc_httpd/web/app.js` 第 58–97 行:

```js
function $(id) { return document.getElementById(id); }

// 远程面板未配对 / 登录过期 → 跳配对页。
// 后端把 "/" 作为公共 SPA 入口放行,但数据接口需要 hnc_token cookie,缺失即 401;
// SPA 必须据此自动跳到 /pair(见 hnc_httpd middleware.go 注释)。之前只有写路径
// (/api/action) 这么做,读/轮询路径把 401 当普通错误显示,导致未配对用户卡在
// "加载失败: HTTP 401" 永远到不了配对页。守卫防止多个并发 401 重复跳转 / 循环。
var __pairRedirecting = false;
function redirectToPair() {
  if (__pairRedirecting) return;
  __pairRedirecting = true;
  try { setStatus(false, '未配对 · 正在跳转配对页…'); } catch (_) {}
  setTimeout(function(){ try { window.location.href = '/pair'; } catch (_) {} }, 600);
}

// hotfix4: bounded async transport. fetch() can stay pending for a long time
// on unstable mobile links, keeping in-flight flags true and making the UI look
// frozen. AbortController is available on modern Android WebView; fallback keeps
// compatibility on older engines.
function fetchWithTimeout(url, opts, timeoutMs) {
  opts = opts || {};
  timeoutMs = timeoutMs || 10000;
  // 任一 API 拿到 401 (未配对/过期) → 统一跳配对页. 在中心助手里做, 所有读写
  // 端点都覆盖, 调用方各自的 r.ok / status 处理不受影响.
  function checkAuth(r) { if (r && r.status === 401) redirectToPair(); return r; }
  if (typeof AbortController === 'undefined') {
    return fetch(url, opts).then(checkAuth);
  }
  var ctrl = new AbortController();
  var t = setTimeout(function(){ try { ctrl.abort(); } catch (_) {} }, timeoutMs);
  var nextOpts = {};
  Object.keys(opts).forEach(function(k){ nextOpts[k] = opts[k]; });
  nextOpts.signal = ctrl.signal;
  return fetch(url, nextOpts).then(function(r){
    clearTimeout(t);
    return checkAuth(r);
  }, function(e){
    clearTimeout(t);
    throw e;
  });
```

**写操作 callAction(POST /api/action)** — `daemon/hnc_httpd/web/app.js` 第 596–639 行:

```js
// 所有写操作走 POST /api/action, 带 X-HNC-CSRF: 1 header
var actionInFlight = {};
function actionKey(action, params) {
  params = params || {};
  // rc39 (P2-12): include action in the per-device key so different ops on the
  // SAME device (e.g. limit then block) aren't falsely de-duped as "busy".
  return params.mac
    ? ('dev:' + String(params.mac) + ':' + String(action || ''))
    : ('global:' + String(action || ''));
}
async function callAction(action, params) {
  params = params || {};
  var key = actionKey(action, params);
  if (actionInFlight[key]) {
    return {status: 409, ok: false, error: 'busy', detail: 'same action is already running'};
  }
  actionInFlight[key] = true;
  try {
    var resp = await fetchWithTimeout('/api/action', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-HNC-CSRF': '1'
      },
      body: JSON.stringify({action: action, params: params})
    }, 15000);
    var data = {};
    try { data = await resp.json(); } catch(_) {}
    return {status: resp.status, ok: data.ok === true, error: data.error || '', detail: data.detail || ''};
  } catch (e) {
    var msg = String(e && e.message || e);
    if (e && e.name === 'AbortError') msg = 'request timeout';
    // The server-side shell action may still finish after a client timeout. Refresh
    // shortly so the UI converges instead of staying stale.
    setTimeout(function(){ loadDevices({force:true}); }, 1200);
    return {status: 0, ok: false, error: 'network', detail: msg};
  } finally {
    delete actionInFlight[key];
  }
}

// toast 显示短反馈
// kind: 'ok' (绿) / 'err' (红) / 'info' (蓝)
```

**SSE:EventSource('/api/events') 与轮询回退** — `daemon/hnc_httpd/web/app.js` 第 1038–1065 行:

```js
var __remoteSSE = null;
var __sseUp = false;
function stopRemoteSSE() {
  if (__remoteSSE) { try { __remoteSSE.close(); } catch (e) {} __remoteSSE = null; }
  __sseUp = false;
}
function startRemoteSSE() {
  if (typeof EventSource === 'undefined') return false; // 不支持 → 调用方走轮询
  if (__remoteSSE) return true;
  try {
    var es = new EventSource('/api/events'); // 同源, 自动带 auth cookie
    __remoteSSE = es;
    es.addEventListener('changed', function(){
      if (remotePollVisible && !document.hidden) remotePollOnce('force');
    });
    es.onopen = function(){ __sseUp = true; clearRemotePollTimer(); };
    es.onerror = function(){
      // EventSource 会自动重连;断开期间用轮询兜底,重连 onopen 后再停。
      __sseUp = false;
      if (remotePollVisible && !document.hidden) startRemotePolling();
    };
    return true;
  } catch (e) { __remoteSSE = null; return false; }
}
function startRemoteUpdates() {
  // 优先 SSE,不支持则轮询。SSE 连上后会经 'connect' 事件触发首次刷新。
  if (!startRemoteSSE()) startRemotePolling();
}
```

**历史示例**　以下 `daemon/hnc_httpd/web/app.js` 片段来自旧版。当前 WebUI 在 `webroot/js/main.js` 的 `logoutCurrentSession` 中处理登出，须检查第 10.6 节所列回执，不能仅凭 fetch 完成跳转。

```js
// v5.9.92: 走独立 /api/whoami 端点(鉴权) —— rc30.12.30 P0.4 把 session_label
// 从 /api/health 移除后(公共端点拿不到 token), 这里的 badge 和登出按钮
// 3 个版本恒隐藏, doLogout 白写。whoami 是 server.go 注释里规划的那个
// 端点, 现在落地。401 = 未鉴权/会话失效, 静默保持登出隐藏。
function loadSessionInfo() {
  fetch('/api/whoami', { credentials: 'same-origin' })
    .then(function(r) { return r.ok ? r.json() : null; })
    .then(function(d) {
      if (d && d.session_label) {
        var b = $('session-badge');
        if (b) {
          b.textContent = d.session_label;
          b.style.display = '';
        }
        var btn = $('logout-btn');
        if (btn) btn.style.display = '';
        var am = $('auth-mode');
        if (am) am.textContent = '已鉴权';
      }
    }).catch(function(){});
}
loadSessionInfo();

window.doLogout = function() {
  if (!confirm('登出并撤销本设备授权?\n\n下次访问需要重新配对。')) return;
  fetch('/api/logout', { method: 'POST', credentials: 'same-origin' })
    .then(function(){ window.location.href = '/pair'; })
    .catch(function(e){ alert('登出失败: ' + (e.message || e)); });
};

```


### 15.3 配对页 `web/pair.html` 提交逻辑原样摘录

**?prefill=XXXXXX 快捷链接自动提交** — `daemon/hnc_httpd/web/pair.html` 第 162–185 行:

```html
  /* v4.0 Patch 2.d: ?prefill=XXXXXX 自动填充 PIN + 自动提交
   * 主人本机点"复制快捷链接"→ 通过消息 app 发给远端 → 远端点开就自动登录
   * 格式校验: 必须 6 位数字,其它视为手输模式不自动填 */
  function getPrefillPin(){
    try {
      var m = window.location.search.match(/[?&]prefill=([0-9]{6})(?:&|$)/);
      return m ? m[1] : null;
    } catch(e){ return null; }
  }
  var prefillPin = getPrefillPin();
  if(prefillPin){
    pinInput.value = prefillPin;
    // 清 URL 里的 prefill (防止返回/刷新/分享时 PIN 暴露)
    try {
      var cleanUrl = window.location.pathname + window.location.hash;
      history.replaceState(null, '', cleanUrl);
    } catch(e){}
    // 自动提交(给用户 0.5 秒看一眼"正在自动登录")
    showMsg('info', '检测到配对链接,正在自动登录…');
    setTimeout(function(){
      // 触发 submit 走下面的 submit handler
      if(form.requestSubmit) form.requestSubmit();
      else form.dispatchEvent(new Event('submit', {cancelable:true, bubbles:true}));
    }, 500);
```

**PIN 提交与错误分支** — `daemon/hnc_httpd/web/pair.html` 第 187–256 行:

```html

  form.addEventListener('submit', async function(e) {
    e.preventDefault();
    var pin = pinInput.value.trim();
    if (pin.length !== 6) {
      showMsg('error', '请输入 6 位数字 PIN');
      return;
    }

    btn.disabled = true;
    btn.textContent = '验证中…';
    msg.className = 'msg';

    try {
      var body = new URLSearchParams();
      body.append('pin', pin);
      var resp = await fetch('/api/pair/verify', {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: body.toString(),
        redirect: 'manual'
      });

      // 302: 配对成功
      if (resp.type === 'opaqueredirect' || (resp.status >= 300 && resp.status < 400)) {
        showMsg('info', '✓ 配对成功,正在跳转…');
        setTimeout(function(){ window.location.href = '/'; }, 400);
        return;
      }

      // 错误响应
      var data = {};
      try { data = await resp.json(); } catch(_) {}
      var errMsg = data.error || '未知错误 (HTTP ' + resp.status + ')';

      if (resp.status === 429) {
        var sec = data.locked_for_sec || parseInt(resp.headers.get('Retry-After')) || 600;
        var mins = Math.ceil(sec / 60);
        showMsg('error', '[BLOCKED] 尝试次数过多,请 ' + mins + ' 分钟后重试');
      } else if (resp.status === 410 || errMsg.indexOf('expired') >= 0) {
        showMsg('error', '[EXPIRED] 配对码已过期,请回本机重新生成');
      } else if (errMsg.indexOf('no active') >= 0) {
        showMsg('error', '当前没有活动配对请求,请先在本机点"生成配对码"');
      } else if (errMsg.indexOf('wrong pin') >= 0) {
        // v4.0 Patch 2.d: 显示剩余次数
        var rem = data.attempts_remaining;
        if (typeof rem === 'number' && rem >= 0) {
          if (rem === 0) {
            showMsg('error', 'PIN 错误,已达到尝试上限');
          } else if (rem === 1) {
            showMsg('error', '[WARN] PIN 错误,<b>最后 1 次机会</b>,再错就锁 10 分钟');
          } else {
            showMsg('error', 'PIN 错误,还有 ' + rem + ' 次机会');
          }
        } else {
          showMsg('error', 'PIN 错误,请检查后重试');
        }
      } else if (errMsg.indexOf('bad pin format') >= 0) {
        showMsg('error', 'PIN 格式错误(应为 6 位数字)');
      } else {
        showMsg('error', errMsg);
      }
    } catch(err) {
      showMsg('error', '网络错误: ' + (err.message || err));
    } finally {
      btn.disabled = false;
      btn.textContent = '验证并登入';
      pinInput.focus();
      pinInput.select();
    }
```


### 15.4 给新前端数据层的建议骨架(非现有代码,仅示意)

```js
// transport: 'ksu' | 'browser'
const isKsu = typeof window.ksu?.exec === 'function';
async function request(method, path, body) {
  if (isKsu) {
    const secret = await loadSecretOnce();                  // cat run/local_admin.secret,校验 64 hex
    const args = ['curl -sS --connect-timeout 1 --max-time 6'];
    if (method === 'POST') args.push("-X POST -H 'Content-Type: application/json' -H 'X-HNC-CSRF: 1' --data " + sq(JSON.stringify(body || {})));
    if (secret) args.push('-H ' + sq('X-HNC-Local-Admin: ' + secret));
    args.push(sq('http://127.0.0.1:8444' + path));
    const r = await ksuExec(args.join(' '));                 // → {exitCode, stdout, stderr}
    if (r.exitCode !== 0) throw new Error('bridge ' + r.exitCode);
    return JSON.parse(r.stdout || '{}');
  }
  const res = await fetch(path, { method, credentials: 'same-origin',
    headers: method === 'POST' ? { 'Content-Type': 'application/json', 'X-HNC-CSRF': '1' } : {},
    body: method === 'POST' ? JSON.stringify(body || {}) : undefined });
  if (res.status === 401) { location.href = '/pair'; throw new Error('auth'); }
  return res.json();
}
const action = (name, params) => request('POST', '/api/action', { action: name, params: stringifyValues(params) });
```

## 16. 新旧前端覆盖差异

### 16.1 后端有、旧 KSU 前端(`webroot/index.html`)没用的

| 接口 | 谁在用 | 说明 |
|---|---|---|
| GET `/api/whoami` | 远程 SPA | 本机 secret 身份调用恒 401,KSU 前端用不上 |
| GET `/api/events` | 远程 SPA | ksu.exec 无法承载长连接;且基线恒 500(§3.3) |
| POST `/api/logout` | 远程 SPA | 本机无 cookie |
| GET `/pair`、POST `/api/pair/verify` | `pair.html` | 远程配对专用 |
| GET `/api/self/attrib` | **无人使用** | 两个前端都没调用,可作为新前端"本机 App 流量明细"数据源 |
| GET `/api/exports/<name>.zip` | 远程 SPA 列表里给下载链接 | KSU 前端只显示路径(file:// 下不能下载) |
| GET `/json-health.html`、`/changelog.html` | 浏览器直接打开 | KSU 前端用相对路径 `fetch('changelog.html')` 读模块目录文件,不经 httpd |
| action `template_apply` | **无人使用** | 前端都直接展开模板调 `rule_set` |

远程 SPA(`web/app.js`)只覆盖了子集:`/api/live`、`/api/capabilities`、`/api/iface_info`、`/api/devices`、`/api/stats`(不传 source → legacy)、`/api/events`、`/api/health`、
`/api/whoami`、`/api/logout`、`/api/dpi_state`、`/api/self/ifaces`、`/api/self/toggle`、`/api/exports`、`/api/export`,以及 10 个 action
(`rule_set rule_clear bl_add bl_del delay_set delay_clear rule_sqm device_rename app_limit_set app_limit_clear`)。

### 16.2 前端调了 / 读了,但后端没有的

路径层面:两个前端调用的所有 `/api/*` 路径**都已注册**,没有调用不存在的端点。字段/状态层面有以下"后端从不提供"的读取:

| 前端位置 | 读取 | 实际 |
|---|---|---|
| `web/app.js:957-958` `updateRemoteFreshness` | `/api/live.snapshot_age_ms`、`snapshot_stale`、`refresh_requested` | 后端没有这些字段 → 远程 SPA 的"数据新鲜度"恒显示"刚刚"(本机前端已改为按客户端最后成功轮询时间计算) |
| `web/app.js:170` 附近 `loadDevices` | `/api/devices` 返回 `503` 的分支 | 后端 `/api/devices` 永远 200 |
| `web/app.js:123/135` | `/api/live`、`/api/capabilities` 返回 404 时降级 | 两者均已注册,仅兼容极老后端 |
| `webroot/index.html:11498-11510` | `/api/metrics` 的 `snapshot_age_ms`、`json_cache_hits/misses`、`snapshot_refresh_count`、`shell_fallback_count`、`offload_check_count` | 后端恒返回 `instrumented:false`,这些字段不存在(前端走 `instrumented===false` 分支,属死代码) |
| `middleware.go` 公开白名单 | `/api/pairing/status` | 从未注册路由 → 404(没有前端调用,仅注释/白名单漂移) |
| 设计文档层面 | 配对状态查询、pair_success 读取、模板增删 | 无 HTTP 端点,旧 KSU 前端靠 `ksu.exec` 直接读写文件完成;浏览器前端无法实现这些功能 |

## 17. v5.11 审计修复导致的行为差异

正文中标注"v5.11"的行为来自紧随本文档之后的审计修复提交(`daemon/hnc_httpd`),汇总表在该提交中补全。

## 18. v5.19 新增接口与动作

> 来源:`daemon/hnc_httpd/sim.go`、`sim_merge.go`、`phone_usage.go`(+`phone_usage_sim.go`)、`limit_policy.go`、`app_time.go`。
> 新增 4 个 mux 路由(均需鉴权、只读、GET):`/api/sim`、`/api/phone_usage`、`/api/app_time`、`/api/dpi_unknown`;
> `/api/action` 新增 `sim_*`(6 个)、`phone_usage_set`、`quota_set/quota_clear/schedule_set/schedule_clear`、
> `app_time_limit_set/app_time_limit_del/category_block_set`。所有 params 仍是字符串。

### 18.1 模拟环境(调试用):GET `/api/sim` + `sim_*` 动作

- 状态文件 `$HNC/data/sim.json`(`{enabled, devices:[…], seed}`,tmp+rename)。模拟设备 MAC 一律是本地管理地址
  **`02:5e:00:xx:xx:xx`**(小写冒号),最多 32 台。今日累计(字节/小时、主应用活跃秒数)只在内存里按速率积分,不落盘;
  速率由 `(时间, seed, mac)` 决定(可复现),`blocked`/`offline` → 0,限速 → 封顶。
- **开启时(enabled 且至少一台)**,下列只读接口会把模拟设备合并进去,条目形状与真实条目一致并额外带 `"sim": true`:
  `/api/devices`、`/api/live`、`/api/events`、`/api/connections`、`/api/app_usage`、`/api/stats`(legacy)、`/api/usage_month`、
  `/api/online_hours`、`/api/dpi_history`、`/api/dpi_state`(`clients["sim-<mac>"]`)、`/api/app_limits`、
  `/api/app_time`(§18.5)、`/api/dpi_unknown`(§18.6)、`/api/phone_usage`(§18.2),以及 `/api/devices` 的 `quota/schedule/effective`(§18.3)。
  **关闭时所有接口输出与没有此功能时逐字节一致**。`/api/config.sim_enabled` 反映开关。
- **安全闸**:任何带 `mac` 的动作,只要 mac 是已登记的模拟设备(或模拟环境开启时任何 `02:5e:00` 前缀),在分发最前面被截走,
  只改 `sim.json` 里那台设备,**绝不调用脚本 / tc / iptables**。能改模拟状态的:`rule_set`、`template_apply`、`rule_clear`、`bl_add`、`bl_del`、
  `delay_set`、`delay_clear`、`rule_sqm`、`device_whitelist_set`、`device_rename`、`device_ident_set`、`conn_block_add/del`、`app_limit_set/clear`
  (校验规则与真实动作相同);其余带 mac 的动作对模拟设备是空操作(`ok:true`,detail「模拟设备: 该动作不影响模拟状态(未触达系统)」)。
  例外:纯配置类动作 `quota_set/quota_clear/schedule_set/schedule_clear/app_time_limit_set/app_time_limit_del/category_block_set`
  **放行**给原处理函数(只写策略文件),执行层对 `02:5e:00` 一律跳过,所以界面能看到模拟设备的配额/时段/时长上限视图,但什么都不下发。
  模拟环境开启时,未登记的 `02:5e:00` MAC → `ok:false, error:"not found"`。

GET `/api/sim`(仅 GET,其他方法 405):

```json
{
  "ok": true, "enabled": true, "count": 6, "seed": 123456789,
  "presets": ["busy", "home", "idle"],
  "types": ["tv", "phone", "laptop", "tablet", "game", "iot", "pc"],
  "mac_prefix": "02:5e:00:", "max": 32,
  "devices": [{
    "mac": "02:5e:00:1a:2b:3c", "ip": "192.168.43.120", "name": "模拟-客厅电视", "hostname": "MiTV-1A2B",
    "vendor": "Xiaomi", "type": "tv",
    "rx_bps": 3145728, "tx_bps": 92160,          // 基准速率 Byte/s(实际速率 = 基准 × (1 ± jitter·噪声))
    "jitter": 0.2, "app_id": "iqiyi", "app_name": "爱奇艺", "category": "video",
    "blocked": false, "limit_down_mbps": 0, "limit_up_mbps": 0, "delay_ms": 0, "created": 1790000000,
    // 以下仅在设置过时出现: jitter_ms, loss_pct, sqm, whitelist, offline, app_limits{app_id:down_mbps}, conn_blocks[], ident{}
    "cur_rx_bps": 3012345, "cur_tx_bps": 90000,  // 当前实际速率
    "online": true,
    "today_rx_bytes": 123456789, "today_tx_bytes": 3456789,
    "today_active_sec": 18000                    // 主应用今日活跃秒数(与 /api/app_time 同口径)
  }]
}
```

| action | params | 说明 / 成功 detail |
|---|---|---|
| `sim_set` | `enabled`(`true/1/on/yes` / `false/0/off/no`) | 开关。`"模拟环境已开启(N 台模拟设备)"` / `"模拟环境已关闭"` |
| `sim_device_add` | 全部可选:`name`(≤24 字)、`type`(tv\|phone\|laptop\|tablet\|game\|iot\|pc,空=随机)、`rx`/`tx`(Byte/s,可带 `k`=1024/`m`=1048576 后缀,≤1.25e9)、`app`(app_id,`[a-z0-9_-]{1,32}`,空=无应用)、`jitter`(0–1)、`ip`(私网 IPv4)、`vendor`(≤24)、`hostname`(≤32) | 未给的字段按类型模板随机。未知参数 → 400。detail 是 JSON 字符串 `{"mac":"02:5e:00:…","name":"…"}` |
| `sim_device_update` | `mac` 必填 + 上表字段 + `app_name`(≤32)、`category`(`[a-z0-9_-]{1,32}`)、`blocked`、`offline`、`limit_down_mbps`/`limit_up_mbps`(0–10000)、`delay_ms`(0–5000) | 全部先校验,任一失败整体不改。`"updated <mac>"` |
| `sim_device_del` | `mac` | `"deleted <mac>"`;不存在 → `not found` |
| `sim_clear` | — | 删除全部模拟设备(不改开关)。`"cleared N sim device(s)"` |
| `sim_preset` | `preset`:`home`(6 台晚间家庭)\|`busy`(8 台高负载,含已限速/已拉黑/加延迟各一台)\|`idle`(4 台心跳级,一台离线) | 替换全部模拟设备并**自动开启**。`"已载入预设 <name>(N 台), 模拟环境已开启"` |

### 18.2 本机 / 热点月流量:GET `/api/phone_usage` + `phone_usage_set`

如果当前套餐没有单独设置结算日，会继续沿用已确认的兼容来源。此前采用的配置丢失、损坏或无法确认时，接口返回 HTTP 503、`ok=false` 和 `error="config_unavailable"`。客户端应清除旧结果并显示 `detail`，恢复原配置后重新读取。未能确认结算日时不得用每月 1 日代替原账期来发套餐提醒。首次启用且没有原有配置的默认值不变。

`sources.history_incomplete=true` 和 `sources.history_note` 说明覆盖不全、换卡换槽或卡槽证据不足。`sources.clock_pending=true` 表示时钟尚待核实。套餐进度按计费周期计算，切换今天、周或月不改变套餐分母。保留未归属蜂窝用量的说明，客户端不能将它伪装成另一张卡。

- 整机网卡计数来自 `/proc/net/dev`，通常每 60 秒采样，熄屏、无面板且未开热点时可放慢至 300 秒。接口分类:`cell`(`rmnet_data*`/`rmnetN`/`ccmni*`/`seth_lte*`/`wwan*`;
  不计 `v4-rmnet*`、`r_rmnet*`、`rmnet_ipa*` 等防重复)、`wifi`(`wlan0` 且不是热点口)、`hotspot`(当前热点口,取不到按 `ap*`/`softap*`/`swlan*`)。
- 本机 ≈ 上游 − 热点(逐方向截 0);上游 = `ip route get 1.1.1.1` 出口,再用增量交叉校验。默认数据卡最长缓存 5 分钟。上游路由变化或多卡设备有新增蜂窝流量时，采样器提前复核数据卡。两次采样之间换卡且切换时刻不明时，过渡用量与其他暂无法识别的蜂窝用量保留在原始日账的 slot 0。
- 报表、校准和套餐提醒仅在系统统计能唯一覆盖未归属用量时，将其计入相应卡槽。局部对账窗口中的唯一用量不能证明整个账期的归属。`unattributed_cell_bytes` 表示所选时段内无法分卡的原始收发量，`unattributed_cycle_bytes` 表示当前账期未归属的自采用量。这两项可能与系统套餐统计重叠。旧版日账若只记录归并总量，原始收发方向仍按旧账展示，套餐和提醒将未证实的归并量转回待定。
- 日账存储在 `data/phone_usage.YYYYMMDD.json`，保留 400 天，兼容旧版 `run/` 日账。配置文件为 `data/phone_usage_config.json`。
- `run/phone_usage_state.json` 存接口计数和告警去重信息。提交时先把当次计数与有变化的日账写到同目录的 `.pending` 临时状态，再逐日替换，最后改名。进程重启按提交序号比较正式状态、待提交项和冷启动副本，同序号优先正式状态。若主账更新，跳过旧快照并丢弃与它配套的旧接口基线，避免把差额补到下一期。
- 当 `run/` 由内存盘提供，重启手机会清空它。另在 `data/phone_usage_boot.json` 保存启动标识与套餐提醒去重记录。若日账更新失败且仍可写入该文件，会暂存未提交的日账，成功重试后移除暂存内容。两次启动标识都可读且不同时，计入开机到首轮采样间的用量。首次安装只建立基线。存储全盘不可写或突然断电时，无法保证找回未落盘数据。
- 接口计数读取不完整时保留上次有效基线。日账和采样状态携带同一次提交的顺序标记，恢复时优先采用较新的记录，防止旧副本覆盖日账。告警按账期、卡槽和档位去重，到达和超过套餐总量共用一次用尽提醒。
- 新日账带版本号、绝对日界和各分类的收发字节数。主账和恢复副本都必须提供非空值的 `cell` 映射，可用 `{}` 表示没有蜂窝流量。每个收发对正好含两个非负整数，如 `[0,0]`。旧版允许省略附加分类。
- 首次有效采样确定本机计费时区，之后换区或重启仍用该时区计算日界、账期、校准和告警。响应中的 `billing_timezone` 是时区名或固定偏移，`billing_offset_seconds` 是查询时相对 UTC 的秒数。`since_date`、`cycle_start_date`、`cycle_end_inclusive` 给出该时区的日期，格式为 `YYYY-MM-DD`，`cycle_end` 仍是下一个账期起点的 Unix 秒数。
- 挂起时按包含深睡的开机经过时间判断时钟跳变。长时间跨日差分或缺少绝对日界的旧账保留原字节数，以 `sources.date_uncertain` 和 `sources.date_note` 提示。账期首日无法确认归属的本机用量不单独触发提醒。跨日时间未获确认时，`sources.clock_pending` 为真，使用上次可信日期展示用量。
- `calibration.window_full` 只在有效采样基线覆盖本期、最近仍连续且应有的日账未缺失时为真。无流量日可以不生成文件。首小时中途建立基线或仅存在更早账期的文件，都不能证明已覆盖本期。
- 读取所选时段或当前账期时，遇到无法读取、内容损坏或日期不符的日账，接口返回 HTTP 503 和 `usage_unavailable`。对账暂停，原因标为 `local_ledger_unavailable`。账期不完整时不会据此触发套餐告警或写入校准。请先保留原件，检查存储并从同一天的可信备份恢复。若接口计数仍连续，当天后续采样可补回期间增量。
- Query:`period=cycle|month|today|7d|30d`(默认 `cycle` = 当前计费周期;其它值 → 400 `{"error":"period must be cycle|month|today|7d|30d"}`)。

```json
{
  "period": "cycle", "since": 1788192000, "until": 1790000000,
  "billing_day": 1, "cycle_start": 1788192000, "cycle_end": 1790784000,
  "config": {"billing_day": 1, "warn_percent": 80, "plan_sim1_gb": 30, "plan_sim2_gb": 0},
  "totals": {                                   // 全部 {rx, tx, total} 字节; hotspot 是客户端视角 rx=下载 tx=上传
    "cellular": {"rx": 0, "tx": 0, "total": 0}, "wifi": {…}, "hotspot": {…}, "local": {…}
  },
  "hotspot_via": {"cell": {"rx":…,"tx":…,"total":…}, "wifi": {…}, "unknown": {…}},   // 热点流量走的上游
  "by_sim": [{
    "slot": 1, "carrier": "中国移动", "carriers": ["中国移动"],
    "rx": 0, "tx": 0, "total": 0, "local_rx": 0, "local_tx": 0,
    "hotspot_total": 0,                          // total − local
    "cycle_used": 0,                             // 本计费周期用量(不论 period)
    "plan_bytes": 32212254720, "used_pct": 12.3, // 无套餐时 plan_bytes=0, used_pct=null
    "is_default_data": true
  }],
  "by_day": [{"date": "2026-09-30", "cell": 0, "wifi": 0, "hotspot": 0, "local": 0, "local_cell": 0, "local_wifi": 0}],
  "by_hour": [{"h": 0, "cell": 0, "wifi": 0, "hotspot": 0, "local": 0, "local_cell": 0, "local_wifi": 0}],   // 仅 period=today,24 项
  "default_sim": {"slot": 1, "carrier": "中国移动", "sub_id": 1},            // 未探测过为 null
  "hotspot_by_device": {"endpoint": "/api/usage_month", "note": "…"},
  "sources": {"sim_detect": "ok|unknown", "sim_source": "settings|isub|getprop|", "ifaces": [{"name":"rmnet_data0","class":"cell"}],
              "hotspot_iface": "wlan2", "upstream": "cell", "counters": "/proc/net/dev", "last_sample": 1790000000, "error": "…(可选)"},
  "sim_included": true,                          // 仅模拟环境开启时出现
  "sim_hotspot": {"rx": 0, "tx": 0, "total": 0}  // 仅模拟环境开启时: 叠加进来的模拟热点字节
}
```

- `by_day` 和 `by_hour` 中的 `cell`、`wifi` 是上游计数。`local` 是估算的本机用量，可确认拆分时同时返回 `local_cell`、`local_wifi`。旧小时记录缺少拆分时，只使用本机合计。`hotspot` 为独立的共享用量，即使上游为零或少于共享量也保留实际计数。
- **模拟环境**:模拟设备今天的字节(客户端视角 [下载, 上传])叠加到**今天那天的内存副本**:`totals.hotspot` 与 `totals.cellular` 各加同样字节
  (上游按蜂窝算,记给当前默认数据卡 → `by_sim[].total/cycle_used/hotspot_total/used_pct` 随之变化)、`hotspot_via.cell`、`by_day` 今天那行、
  `by_hour`;`local`/`wifi` 不变。按卡套餐先用真实用量选定来源并完成手动校准，再叠加模拟量、重算百分比。`hnc_cycle_used`、`netstats_cycle_used` 和 `raw_cycle_used` 均不含模拟量。**不写入日文件、不参与 `phone_quota` 告警**。关闭时没有 `sim_included`/`sim_hotspot`。

`phone_usage_set`(全部可选,只改传了的;任一非法整体拒绝;一个都没传 → 400):

| param | 取值 |
|---|---|
| `billing_day` | 1–28(计费日;设备配额的月周期也用它) |
| `plan_sim1_gb` / `plan_sim2_gb` | 0–100000(GiB,0 = 无套餐) |
| `warn_percent` | 1–100(默认 80) |
| `anchor_sim1_gb` / `anchor_sim2_gb` | 掌厅当前已用量，单位 GiB。范围 0–100000。传 `-1`、`clear` 或空字符串清除该卡校准，省略则保留 |
| `use_netstats` | `auto`、`prefer` 或 `off`。系统来源不可用时使用本机计数 |

录入校准时，如采样器已启动，两卡共用一次接口读取。后台采样繁忙时可返回 `usage_busy`，计数读取或保存失败时可返回 `usage_unavailable`。这两种情况都不会更新套餐配置。保存后重新读取 `config` 和 `by_sim`。以 `cycle_used` 和 `plan_bytes` 的字节数判定预警或超额，`used_pct` 仅供显示。

校准时新补读的蜂窝流量先计入 `totals.cellular`。未核实卡槽的部分计入 `unattributed_cell_bytes` 或对应账期的 `unattributed_cycle_bytes`。后台采样确认归属后，单卡的 `raw_cycle_used` 包含这笔补采，但不会将录入前的流量再次加到校准值上。只修改套餐上限时，省略未编辑的校准字段。

录入后只累加分界之后的流量。若系统统计桶横跨校准时刻，按重叠时长估算该桶的占比。换卡或退订后无法唯一归属的用量保留为 `unattributed_cycle_bytes`。旧校准缺少录入日分界数据时继续使用原有基准。

### 18.3 设备流量配额 / 分时段限速:`quota_set` `quota_clear` `schedule_set` `schedule_clear` + `/api/devices` 字段

- 配置 `data/limit_policies.json`,运行状态 `data/limit_ctl_state.json`。控制器每分钟(动作成功后立即 poke)一轮:用量累加 → 配额判定 → 期望规则 →
  与上次不同才经 `rule_set/rule_clear/bl_add/bl_del` 同一条链路落地。优先级 **block(手动黑名单)> quota > schedule > manual**;
  配额 throttle 在下层结果上取更严;时段窗口替换手动限速(`down/up=0` = 该时段不限速);覆盖结束恢复到用户的手动基线。
- 用量 = `devices.json` 计数器差分累加与 `run/stats.YYYYMMDD.jsonl` 同窗口合计取 max;日 = 本地零点,月 = 计费日(§18.2 `billing_day`)起。
- MAC 必须小写冒号(`quota_set`/`schedule_set` 还拒绝受保护 MAC)。

| action | params | 说明 |
|---|---|---|
| `quota_set` | `mac`;`daily_gb`(0–1e6)、`monthly_gb`(0–1e7)至少一个 >0(GiB = 1073741824 字节);`action`=`throttle`(默认)\|`block`;`throttle_mbps`、`throttle_up_mbps`(0 或 0.064–10000) | throttle 缺省 1 / 0.5 Mbps;只给下行时上行 = 下行/2。detail `"quota saved"` |
| `quota_clear` | `mac` | detail `"cleared"` / `"nothing to clear"` |
| `schedule_set` | `mac`;`windows` = JSON 数组字符串,1–16 项,每项 `{"days":[0-6…](空=每天, 0=周日),"start":"HH:MM","end":"HH:MM","down_mbps":0,"up_mbps":0,"block":false}` | 未知字段拒绝。`start==end` = 全天;`start>end` = 跨零点(属于开始那天);多窗口取第一个命中的。省略 `days` 或传空数组表示每天。未封锁且上下行均为零表示不限速。天数、方向速率和封锁字段不接受显式 `null` 或重复字段。detail `"schedule saved"` |
| `schedule_clear` | `mac` | 同 `quota_clear` |

编辑时分别保存设备行的 `quota_revision` 与 `schedule_revision`。新增、更新和清除都把对应的值原样传入 `params.revision`。没有配置时版本为 `none`。旧客户端可以省略该参数。提交过期版本返回 HTTP 409 和 `error=conflict`，需要重读后重新编辑。

设备配额写入成功后，动作响应的 `quota_revision` 对应该次写入。继续编辑同一设备时，使用这份回执作为下一次提交的版本。其他窗口又做过修改时，服务端仍会拒绝旧版本。

保存配置后如果 `effective.policy_pending=true`，控制器仍需同步。要确认当前控制状态，应检查最新的 `effective`、对应方向的队列或防火墙回读，并在客户端分别测量实际效果。

`/api/devices` 每行都新增(`limitCtl.annotateDevices`):

```json
"quota": {                          // 无配额 → null
  "daily_gb": 5, "monthly_gb": 0, "action": "throttle", "throttle_mbps": 1, "throttle_up_mbps": 0.5,
  "used_today": 1234567, "used_month": 98765432,      // 字节(tx+rx)
  "state": "ok|warn|exceeded", "exceeded_period": "daily|monthly|",
  "applied": true,                  // 已超限且当前生效原因就是 quota
  "billing_day": 1, "month_start": 1788192000,
  "sim": true, "enforced": false    // 仅模拟设备
},
"schedule": {                       // 无时段 → null
  "windows": [ … ], "active_window_index": 0,         // -1 = 当前不在任何窗口
  "sim": true                       // 仅模拟设备
},
"effective": {                      // 每行都有
  "down_mbps": 1, "up_mbps": 0.5, "blocked": false,
  "reason": "manual|schedule|quota|block",
  "manual_limit": {"down_mbps": 10, "up_mbps": 5}, // 可选，供手动编辑和撤销
  "manual_blocked": false,           // 手动名单可核对时才提供
  "schedule_blocked": false, "quota_blocked": false, // 各自的断网目标，可同时命中
  "apply_error": "…",               // 可选: 上次落地失败
  "sim": true, "enforced": false    // 仅模拟设备
}
```

- `status` 反映当前读到的名单。`effective.manual_blocked` 表示手动选择，缺失时来源待核对。`schedule_blocked` 和 `quota_blocked` 分别表示时段和配额的断网目标，执行结果仍以 `apply_state` 为准。
- `effective.manual_limit` 只在控制器持有与设备行一致的手动基线时返回。临时策略生效期间，表单编辑和撤销使用这两个手动目标。卡片继续展示当前规则与临时目标。旧接口或基线不可用时，不能用临时目标执行撤销。
- 没有策略的设备:`quota=null, schedule=null`,`effective` 由行内 `status/limit_enabled/down_mbps/up_mbps` 给出(reason `manual`/`block`)。
- **模拟设备**:策略照常保存,控制器只算视图、**永不 apply、不落状态、不发告警**。基线 = 模拟设备自己的限速/拉黑状态;
  `used_today` = 模拟今日积分字节,`used_month` = 今日 + 本计费周期此前每天的估算(与 `/api/usage_month` 同一估算),
  所以可以把配额设小来看 `warn/exceeded` 与 `reason:"quota"`;`applied/reason` 表示「真机上会怎样」,`enforced:false` 表示实际什么都没下发。
- 超限告警 `device_quota` 见 §18.7。

### 18.4 应用时长上限 / 类别封锁动作

配置 `data/app_controls.json`(`{time_limits:[{mac,app_id,minutes,ts}], category_blocks:[{mac,category,ts}]}`)。
时长用完 / 类别封锁不写 `conn_blocks.json`,而是展开时现算「派生封锁项」(`source:"app_time"`,`until`=本地次日 0 点;`source:"category"`),
由现有 conn_blocks 机制(IP 层 + DNS 层)落地,过 0 点自动解封。

首次展开达限目标时，服务先尝试提交对应的日表。回执按本地日期、单条时长规则和该设备的合并归属校验。写盘失败后会重试。若服务重载时日表缺失、损坏或仍低于已确认的上限，`usage_available=false`、`app_controls_sync_pending=true`，仅沿用同日仍匹配的已确认时长目标。主动调整上限、删除或拆分设备后重新判断，旧凭据不会延至次日。

应用识别纠正或撤销后，已展开的地址、域名或策略来源可能变化。服务按当前接口、策略来源和实际目标核对回执。尚未匹配时，设备和时长页面显示 `app_controls_sync_pending=true`，不使用旧回执确认新目标已执行。

| action | params | 说明 |
|---|---|---|
| `app_time_limit_set` | `mac`(`aa:bb…`/`aa-bb…`)、`app_id`(`[A-Za-z0-9_.-]{1,64}`)、`minutes`(0–1440;**0 = 删除**) | app_id 必须是「真应用」(规则库里有且类别不属系统/SDK,或今天见过);模拟设备另接受模拟应用库里的应用。上限 200 条。成功后重算封锁(结果不变不跑脚本) |
| `app_time_limit_del` | `mac`、`app_id` | 不存在 → `not found` |
| `category_block_set` | `mac`、`category`、`enabled`(`true/1/on/yes`/`false/0/off/no`) | 开启时类别必须是规则库里可封锁的「真应用」类别(模拟设备另接受模拟应用库的类别);已是目标状态 → detail `"no change"`。上限 100 条 |

模拟设备(`02:5e:00`):三个动作只写配置,不重跑同步(detail `"模拟设备: 已保存(只显示, 不下发)"`),派生项在生效集合里被滤掉。
`/api/devices` 有配置的设备行额外带:

```json
"app_time_limits": [{"app_id": "douyin", "name": "抖音", "category": "video", "minutes": 60,
                     "used_sec": 3700, "used_min": 61, "exhausted": true, "enforced": true,
                     "until": 1790006400,          // 仅 exhausted
                     "sim": true}],                // 仅模拟设备(此时 enforced 恒 false)
"category_blocks": [{"category": "game", "app_count": 12, "ts": 1790000000, "enforced": true}]
```

### 18.5 GET `/api/app_time` — 应用使用时长

- 每轮按有效采样间隔折算 8,192 B/10 秒的活跃门槛。整轮达到门槛且应用属于「真应用」档时，将有效秒数按本地日期及小时拆分，写入 `data/app_usage.YYYYMMDD.json` 的 `active` 和 `seen`。例如一次 10 秒采样在零点后 1 秒结束，前日计 9 秒，今日计 1 秒。时长表示网络活跃估计。
- Query:`mac`(可选,小写冒号;非法 → 400 `{"error":"invalid mac"}`)、`days` 1–31(默认 1,含今天)。

```json
{
  "ok": true, "days": 1, "mac": "", "since": "20260930",
  "total_active_sec": 7200,
  "apps": [{
    "id": "douyin", "name": "抖音", "category": "video",
    "active_sec": 3600, "first_seen": 1789970000, "last_seen": 1790000000,
    "by_hour": [0, 0, …, 600],            // 24 个数, 秒
    "sim_active_sec": 3600,               // 仅当含模拟设备的时长
    "sim": true                           // 仅当全部来自模拟设备
  }],
  "by_hour": [{"h": 0, "active_sec": 0}, …],                     // 24 项
  "categories": [{"id": "video", "apps": [{"id": "douyin", "name": "抖音"}]}],   // 可封锁类别
  "informational_rule_ids": ["tencent_game_family"],              // 仅供说明的规则 ID
  "threshold_bytes": 8192, "tick_sec": 10,
  "app_time_limits": [ … ], "category_blocks": [ … ],            // 仅传了 mac 时, 形状同 §18.4
  "sim_included": true                                           // 仅当结果含模拟设备的活跃时长
}
```

- `categories` 使用与分类器相同的分包排序、覆盖、挂靠和内置补全结果，只列可归属到应用的规则。没有匹配器的说明条目单列于 `informational_rule_ids`，最多 1024 个，无条目时可为 `null`。这些 ID 不参与类别计数和封锁。
- **模拟环境**:模拟设备的主应用(属「真应用」档时)按同一阈值积分活跃秒数(实时段按当前速率;首次回填零点至今那段按作息曲线概率决定每 10 分钟是否在用),
  合并进今天的 `apps/by_hour/total_active_sec`;`app_time_limits` 对模拟设备显示真实的 `used_sec/exhausted`,但 `enforced:false`、不封锁、不发告警。

### 18.6 GET `/api/dpi_unknown` — 未识别流量 Top

- app 归不上的连接按目的聚合(有反查名 → 基础域名,否则 IP),每天最多 300 个目的,每个目的最多记 8 台设备。Query:`days` 1–31(默认 1)。

```json
{
  "ok": true, "days": 1, "cap_per_day": 300,
  "total_unknown_bytes": 123456789,        // 按字节账(含被裁掉的尾部)
  "items": [{                              // 按 bytes 降序, 最多 100
    "name_or_ip": "example-cdn.com", "kind": "domain|ip", "sample": "img3.example-cdn.com",
    "bytes": 12345678, "devices": 2, "macs": ["aa:bb:cc:dd:ee:01"],
    "sim": true                            // 仅当该目的只来自模拟设备
  }],
  "sim_included": true                     // 仅当合并了模拟设备
}
```

- **模拟环境**:有主应用的模拟设备把今天 2%–5% 的字节记为未识别(无主应用的设备全部),按 (seed, mac) 确定拆成一个域名(约 70%)+ 一个裸 IP;
  同样的字节也出现在 `/api/app_usage` 的 `_unknown`(未识别)条目里,所以 `total_unknown_bytes` 与 items 对得上。

### 18.7 新告警 kind(均追加到 `run/alerts.jsonl`,经 §6.1 读取)

| kind | 由谁发 | 去重 | id | extra |
|---|---|---|---|---|
| `device_quota` | limit_policy 控制器,设备超出日/月配额时 | 日、月各按设备和周期独立去重 | `device_quota_<去冒号mac>_<daily\|monthly>_<周期键>` | `period`、`period_key`、`used_bytes`、`quota_bytes`、`action` |
| `phone_quota` | phone_usage,某卡本计费周期用量跨过 `warn_percent` 或 100% 套餐(每 5 分钟检查) | 每卡每档每周期一次(直接越过 100% 时不再补发 warn) | `phone_quota_<warn\|over>_sim<slot>_<周期起 YYYYMMDD>` | `slot`、`carrier`、`level`(warn\|over)、`used_bytes`、`plan_bytes`、`cycle_start`、`warn_percent`(无 `mac`) |
| `app_time_warn` | app_time,距上限 ≤5 分钟(上限 >5 分钟时) | 每 (设备, 应用, 天) 一次;已用完时不补发 | `app_time_warn_<去冒号mac>_<app_id>_<YYYYMMDD>` | `app_id`、`app_name`、`minutes`、`used_sec`、`until` |
| `app_time_exhausted` | app_time,今日活跃秒数达到上限(同时开始封锁到次日 0 点) | 同上 | `app_time_exhausted_<去冒号mac>_<app_id>_<YYYYMMDD>` | 同上 |

- 四种告警都只在总开关 `alerts_config.json.enabled` 开启时写入。模拟设备和模拟热点流量不会触发。
- 同一轮达到日限和月限时，`device_quota` 分别写入 `daily` 和 `monthly` 两条站内记录。控制器只执行一次策略，整批只请求一次配额通知。`exceeded_period` 仍优先显示 `daily`。
- 应用时长提醒在配置暂时不可读时延后判断。恢复后仍达标才补记，已用尽时跳过预警。用户明确关闭告警时，已达到的提醒档位当日不再补发。

## 19. v5.21 识别准确度:加密 DNS 策略 / VPN·代理检测 / 共现推断

> 来源:`daemon/hnc_httpd/encdns.go`、`traffic_ident.go`、`ct_new_events.go`、`bin/encdns_sync.sh`、`data/encdns_resolvers.txt`、
> `src/dpid/output/encdns.go`。新增路由 GET `/api/encdns`(鉴权、敏感只读);新增动作 `encdns_set`。

### 19.1 加密 DNS 策略:GET `/api/encdns` + `encdns_set`

配置 `data/encdns.json`:`{"policy":"off|dot|strict","devices":{"<mac>":"off|dot|strict"},"ts":N}`(httpd 写,脚本读)。

| 档位 | 效果 |
|---|---|
| `off`(默认) | 不干预 |
| `dot` | 拒绝 tcp/853(DoT,tcp-reset)与 udp/853(DoQ,端口不可达)→ 私人 DNS「自动」回落明文 53 |
| `strict` | dot + 公共 DoH:解析器 IP 的 tcp/udp 443 REJECT;解析器主机名的明文 DNS 查询 DROP、TLS SNI 命中的 443 连接 tcp-reset(后两者需 xt_string) |

- 范围:`policy` 作用于热点口上的全部设备;`devices` 按 MAC 覆盖(`off` = 该设备豁免全局)。热点未开时全局部分 `pending`,按 MAC 覆盖照常生效。
- **取舍**:「私人 DNS = 指定主机名」(严格模式)的设备在 dot/strict 下不会回落,会**整体无法解析(断网)**。响应里的 `tradeoff` 是给界面直接展示的中文说明。
- 名单:`data/encdns_resolvers.txt`(一行一个主机名 / IP / CIDR;`/data/local/hnc/etc/encdns_resolvers.txt` 优先),dpid 内置同一份(有测试对齐)。

动作 `encdns_set`:

| params | 说明 |
|---|---|
| `policy` | 全局:`off\|dot\|strict`;按设备另可 `inherit`(删除覆盖,跟随全局) |
| `scope` | `global`(默认)\|`device`;带 `mac` 时默认 `device` |
| `mac` | scope=device 必填;模拟设备(`02:5e:00`)拒绝;覆盖最多 64 台 |

返回 `detail`:脚本最后一行 `ENCDNS=off` 或 `ENCDNS=on global=<off|dot|strict|pending> devices=<n> rules=<n> string_layer=<1|0>`;已是目标状态 → `"no change"`。

GET `/api/encdns`:

```json
{
  "ok": true, "policy": "dot", "devices": {"aa:bb:cc:00:00:02": "strict"},
  "device_list": [{"mac": "aa:bb:cc:00:00:02", "policy": "strict"}],
  "policies": ["off", "dot", "strict"],
  "string_layer": "available",            // available|unavailable|unknown(strict 的 SNI/DNS 名字层)
  "counters": {                            // 规则计数，读取失败时为 null，见 counters_error
    "chain": true, "v6": true,
    "dot": {"pkts": 20, "bytes": 1300}, "doh_ip": {"pkts": 11, "bytes": 700},
    "doh_sni": {"pkts": 1, "bytes": 517}, "doh_dns": {"pkts": 4, "bytes": 300},
    "total_pkts": 36, "total_bytes": 2817, "v4_pkts": 29, "v6_pkts": 7
  },
  "dpid": {"dns_seen": 120, "dot_attempts": 3, "dot_flows": 0, "doh_suspect": 2,
           "recent_doh": [{"client_mac": "…", "name": "dns.google", "ts": 0}], "since": 0},  // dpi_state.json 的 encdns 块, 可能为 null
  "tradeoff": "…", "updated_at": 1790000000
}
```

`counters.*.pkts` 统计被拦截的请求包，包含客户端重试。计数脚本的整份输出上限为 4096 字节。接口解析最后一行完整的 JSON，超限或读取失败时返回 `counters=null` 和 `counters_error`。

### 19.2 客户端 VPN / 代理检测:`/api/devices[].vpn`

每台设备最近 5 分钟(按 app_usage 10 秒一轮的连接表差分):

```json
"vpn": {"level": "none|likely|certain", "reason": "WireGuard(udp 51820)", "share": 0.93, "bytes": 5242880,
        "dst": "8.8.9.9", "window_sec": 300}
```

- `certain`:协议特征流(WireGuard 51820 / OpenVPN 1194 / IPsec 500·4500·ESP / L2TP 1701 / PPTP 1723·GRE / WARP 2408 / VPN 服务商域名 / 规则库 vpn·proxy 类)字节占比 ≥ 50%。
- `likely`:特征流占比 ≥ 20%;或 单个「可疑目的」(无域名且归不上应用的 TLS 443 / QUIC 443 / 非标准端口 TCP / 其它 UDP)占比 ≥ 70%、窗口 ≥ 2 MB、持续 ≥ 2 分钟、其余 ≥ 64 KB 的目的 ≤ 3 个(此时 `dst` = 隧道对端)。
- 窗口内总字节 < 256 KB 不判(`none`)。

应用归属:特征流、以及判为 likely 的那个对端 IP 上本来记「未识别」的字节,记到伪应用 **`_tunnel`**(name「VPN/代理隧道」, category `tunnel`),
出现在 `/api/app_usage.by_app`,**不计入应用使用时长**(`/api/app_time` 里没有它)。

### 19.3 共现推断:`inferred_bytes`

目的 IP 无反查名、不在 ip_app_map 的新连接,若同一设备 ±5 秒内新建了某个真应用的连接且只有这一个应用(或它建连数 ≥2 且 ≥ 第二名 2 倍),推测为该应用;
建连时间来自 conntrack NEW 事件,订阅不上时退回 10 秒轮询粒度(此时要求同一轮唯一应用且 ≥2 条建连)。推测按 (设备, IP) 缓存 10 分钟。
为了看到建连后 5 秒内的连接,新出现的无名连接字节会**延后一轮(10 秒)**记账。

- `/api/app_usage`:顶层 `inferred_bytes`;`by_app[].inferred_bytes`(该应用字节中推测来的部分,界面可标「推测」)。
- `/api/dpi_unknown`:新增 `tunnel_bytes`、`inferred_bytes`(已从「未识别」里分出去的两块)。
- 日文件 `run/app_usage.YYYYMMDD.json` 新增可选字段 `inferred: {"mac|app": [up, down]}`(旧文件兼容)。

## 20. v5.22 功耗:GET `/api/power` + `run/activity.json`

> 来源:`daemon/hnc_httpd/power_activity.go`(活动状态)、`power_sched.go`(间隔策略表)、`power_stats.go`(自测采样);
> shell 侧 `bin/hnc_activity.sh`;dpid 侧 `src/dpid/activity`。鉴权、只读、GET。

- `GET /api/power[?refresh=1]`。手动刷新按含休眠的开机时长合并 10 秒内的请求。校时导致上一样本已过期或时间在未来时可立即补采。
  - 仅在 `refresh=1` 时返回 `refreshed`，表示这次请求是否读到新样本。实际尝试采样时还返回 `persisted`，表示报告是否已写入磁盘。读取失败时 `sampled_at` 保留最近有效样本的 Unix 秒，尚无有效样本时为 0。
  - 统计窗口是否可用以 `available` 为准。`reason_code` 区分读取失败（`power_stats_read_failed`）、暂无样本（`power_stats_missing`）、时间或字段异常（`power_stats_invalid`）、过期（`power_stats_stale`）及等待有效窗口（`power_stats_pending`）。
  - `activity`:`{ts, level, screen_on, screen_known, screen_source(backlight|power|display|none), hotspot_active, hotspot_iface, clients_online, webui_active, sse_clients, last_api_ago_s, ct_precise, known}`
  - `level` / `level_label`:`active` 活跃 | `background` 后台(熄屏且无界面)| `no_clients` 热点开着无在线设备 | `hotspot_off` 热点未开 | `unknown`
  - `processes[]`:`{name, label, pid, alive, cpu_pct_5m, cpu_pct_1h, cpu_pct_since_start, cpu_sec_per_hour, basis(1h|5m|since_start|none), wakeups_per_min, rss_kb, window_5m_s, window_1h_s}`;
    name ∈ `hnc_httpd`(含它拉起的脚本)、`hotspotd`、`hnc_dpid`、`dpid_guard`、`watchdog`、`offload_guard`、`clsact_wd`。CPU 含已回收子进程与存活后代;`cpu_pct_*` 为单核百分比。
  - `total`:`{cpu_pct_5m, cpu_pct_1h, cpu_sec_per_hour, wakeups_per_min, rss_kb}`
  - `by_level[]`:`{level, label, seconds, cpu_sec, cpu_sec_per_hour}`(httpd 启动以来各档位下的合计 CPU,对比亮屏/熄屏用)
  - `loops[]`:`{name, label, owner(httpd|watchdog|offload_guard|dpid|dpid_guard), base_interval_s, current_interval_s, multiplier, reason, critical, mirror, last_run_ago_s}`
  - `tips[]`:中文建议;`ts`、`sampled_at`、`sample_every_s`(300)、`samples`
  - `watchdog_actions.actions` 按动作名列出 `calls_1h`、`fails_1h`、可选的 `degraded_1h`、`avg_ms` 和 `max_ms`。`order` 按调用数降序排列。每十分钟一个桶，计入与近一小时相交的桶。时钟回拨时剔除包含未来调用的桶。快照时间在未来、距今超过三分钟或缺少动作表时标记 `stale`。
  - `last_rc` 是最近调用的原始返回码，`last_result` 为 `completed`、`degraded` 或 `failed`。恢复动作返回 8，只有确认接口代次未变、待办已清且需要的激活回执有效时才算降级完成。最近失败另记 `last_fail_at`、`last_fail_rc` 和 `last_fail_reason`。旧快照可能没有结果和原因，不能通过最近一次调用反推失败原因。
- 每次采样将报告写入 `run/power_stats.json`，不含本次请求专用的 `refreshed` 和 `persisted`。自检「进程与资源」新增 `power`(功耗)项。
- `run/activity.json`:httpd 每 15s 探测,变化或每 60s 写一次;单行 JSON,字段顺序固定(shell 用模式匹配读,勿重排)。
  Shell 与 dpid 默认仅接受年龄在 [0, 120) 秒的快照。来自未来的快照或已经满 120 秒的快照均不可信，读取方回到基准间隔。

## 21. v5.23 DPI 二代

### 21.1 TLS 指纹学习 + 纠正识别

- GET `/api/dpi_fp[?all=1]` → `{ok, learned:[{ja4, alpn, port_class, app_id, name, category, purity, support, devices, usable, generic, conf, first_seen, last_seen, top:[{id,name,share}]}], stats:{flows_seen, flows_learned, flows_attributed_by_fp, generic_skipped, entries, usable, binds, seed}, thresholds:{min_support, min_support_multi_device, min_devices, min_purity, half_life_days, user_ip_ttl_days}, user_rules:[…]}`。默认只返回前若干条,`all=1` 全量。学习表存 `data/fp_learned.json`。
- 动作 `dpi_correct {mac?, src_ip?, src_port?, proto?, dst_ip?, dst_port?, hotspot_session_ns?, name?, ja4?, app_id?, app_name?, category?, kinds?, scope?}` 根据 `kinds`（默认 `domain,ip,ja4`）写入 `data/dpi_user_rules.json`。可选已有应用 `app_id`，手填应用只需传 `app_name`，服务端按完整名称分配或复用 ID。目录外的 ID 须附名称。拒绝模拟设备和广告、统计、CDN 类应用。
- 默认 `scope=all`，可用的域名和 JA4 长期生效，IP 规则有效 7 天。共享基础设施域名会跳过，同一请求的 IP 及端口仍可对所有设备生效。选 `scope=device` 仅保存当前 `mac` 的 `dst_ip` 加非零 `dst_port`，三项均必填，不保存全局域名或指纹。旧规则仅有 `mac` 时仍表示记录来源。
- 从连接页纠正时，原样回传该行的 `hotspot_session_ns` 字符串，并将 `proto,src,sport,dst,dport` 依次作为 `proto,src_ip,src_port,dst_ip,dst_port`。只采用当前会话下该设备、该连接的有效握手。会话变化、指纹不符或缺少有效握手时，跳过指纹并在 `detail` 说明。旧调用未带五元组和指纹时，只有当前设备及目标端点唯一命中的有效握手才可补全。独立提交的显式 JA4 仍可用。
- 动作 `dpi_correct_list` 的 `detail` 为 JSON 数组 `[{id, kind(domain|ip|ja4), value, port?, app_id, app_name, category, created, expires?, mac?, scope?}]`。用 `dpi_correct_del {id | all=true}` 撤销。单个应用最多 64 条，全表最多 512 条，整笔新增优先保留，超限替换旧记录。纠正文件无法读取、格式不符或超过 1 MiB 时，以上动作返回失败并保留原件。`/api/dpi_fp` 仍可返回学习结果，同时提供 `user_rules:null` 和 `user_rules_error`。
- `/api/connections?mac=` 每行新增:`app_src`(`user` 你纠正的 / `rule` 规则库 / `name` 域名推断 / `fp` 指纹学习 / `seed` 内置指纹)、`app_conf`(0–1,fp/seed/user)、`ja4`、`owner {key, name, kind}`(IP 归属,见 21.2)、`traffic_type`、`traffic_conf`。
- `/api/app_usage` 新增 `fp_bytes`、`fp_conf`、`user_bytes`。

### 21.2 IP 归属库

`data/ip_owner.bin`(`tools/build_ip_owner.py` 生成)。`owner.kind`:`app`(应用公司,未识别流量在统计里归到 `_org:<key>`,显示「XX系(未细分)」)/ `cloud` / `cdn` / `carrier`(只标归属,不归类)。`/api/dpi_unknown` 的条目带 `owner`,汇总带 `org_bytes`。

### 21.3 流量形态 + 前台应用

从 v6.2.0-rc.3 起，客户端应区分已确认离线、观测中断和历史零用量。设备离线或采样失效时，`traffic_type.type` 可以是 `unknown`，`fg`、`live_apps`、`live_call` 可能缺席，不能沿用上次的实时标签。前台时间线保留已记入的时段，无法确认当前观测时撤下 `current` 和进行中标记。应用计量与通话识别的采样周期不同，各自按最新有效观测判定。

RC3 的手动护航要求当前有明确设备归属，过期或冲突的旧地址不能触发。`/api/v6/express` 中的 `state` 是决策，须结合 `dataplane_status` 和 `dataplane_mode` 判断队列是否核实。`pending_sync` 仍在等待执行，`partial/down_only` 仅能确认下行。归还过程中若有旧激活记录，会在运行文件写入 `cleanup_pending: true` 并关闭旧记录重放，重启后由首轮决策重新确认。无人在线或关热点后，归还失败可自动重试三次，间隔约为 5、10、20 秒。成功后停止，耗尽后等待新的活动变化或手动修复。

从 `forced_macs` 移除手选设备时立即撤销手选优先，包括最后一台。若该设备仍被自动识别选中，则继续护航。实时互动自然结束时仍按 `hold_after_end_sec` 冷却。

自动护航也会读取共享的连接差分。连续双向 UDP 流量满足候选条件并累计至少 8 秒后才可判为通话。该判断属于流量特征推测，不代表识别了通话内容。采集失效、地址换主或停用热点后，旧观测不能续期。仍在冷却中的规则以实际下发结果为准。

- `/api/devices[].traffic_type {type, label, confidence(0–1), since}`,`type` ∈ `video_stream | live_stream | video_call | voice_call | gaming | download | upload | browsing | background | unknown`。
- `/api/devices[].fg {state(active|paused|idle|stale|unknown), app_id, name, category, confidence(0–100), since, reasons[], background:[{app_id,name,category,label}], label("正在用：X"), bg_label("后台：A、B"), score, tick_sec, coarse?, stale?, updated}`。
- GET `/api/fg_timeline?mac=&days=1..8` → `{ok, mac, days, sessions:[{mac, app_id, name, category, start, end, sec, confidence, open}], by_app:[{app_id, name, category, fg_sec, fg_min, sessions, active_sec}], current}`。时间线按天存 `data/fg_timeline.YYYYMMDD.json`。`active_sec` 为按字节阈值算的时长(应用限时用的口径),仅作对照。
  - 连续会话在本地日界拆为首尾相接的两段。旧日写盘失败时，查询仍能看到内存中的完整记录。可选字段 `save_pending_dates` 列出本次查询范围内待重试的历史日期（YYYYMMDD）。刷新成功后该日期从列表移除。内存最多保留前 7 个历史日期，重试成功前退出进程可能丢失未提交的变化。
  - RC3 只有在能核对当前设备归属且有有效观测时才返回实时前台。`current: null` 表示缺少实时判断，仍可读取历史，不能用设备卡片缓存回填。离线或归属失效后不再把历史段标为正在进行。

### 21.4 DNS 接管(可选,默认关)

- 配置 `data/dns_takeover.json` 包含 `enabled, block_mode, log_queries, log_redact, upstream, force_takeover, ts`。封锁方式为 `nxdomain` 或 `zero`。未指定上游时自动选择。默认在应用规则时遇到透明代理会礼让，`force_takeover=true` 才强制接管，写回 `false` 即恢复自动礼让。
- 动作 `dns_takeover_set {enabled?, block_mode?, log_queries?, log_redact?, upstream?, force_takeover?}` 至少带一个参数，写入后立即同步一次。`upstream` 传空串或 `auto` 恢复自动选择。显式指定地址只尝试该上游，即使地址与原自动选择相同，`upstream_kind` 也改为 `custom`。
- GET `/api/dns` → `{ok, enabled, config_valid, active, healthy, state, rules_verified, cleanup_pending, cleanup_retry_at, iface, listen[], port, upstream, upstream_kind, v6:{status,reason}, block_mode, log_queries, log_redact, upstream_config, force_takeover, yield_tproxy, yield_reason, status_note, stats:{queries, cached, blocked, errors, ratelimited, dropped, upstream, upstream_errs, upstream_success_rate, upstream_tcp, servfail, selftests, selftest_errs, selftest_success_rate, stale, stale_flushes, p50_ms, p95_ms, cache_entries}, top_domains_today:[{name,count}], recent?, blocklist:{devices, global}, failopen:{count, last_ts, reason, retry_at}, last_error, last_check, selftest_ms, ip_names}`。
- `stats` 统计本次转发器运行期间的数据。`upstream` 只统计已完成的客户端上游交换，包含保活刷新，不含缓存命中、本地拦截、已取消的刷新和本机自检。`selftests` 单列经过转发器的本机自检交换。网络或报文错误、拒绝的 Fake-IP、SERVFAIL 和 REFUSED 计入各自的 `upstream_errs` 或 `selftest_errs`。两项成功率范围为 0 到 1，没有样本时返回 `null`。`servfail` 统计客户端查询的上游 SERVFAIL，`errors` 统计转发器最终给客户端返回的 SERVFAIL，成功保活只计入 `stale` 和对应上游结果。
- GET `/api/dns/log?mac=&limit=` → `{ok, log_queries, log_redact, mac, entries:[…]}`，按时间从新到旧排列，仅开启查询日志时有内容。两个接口都属于敏感读路径。
- 转发器监听热点 IP 的 15353 端口。只对从热点接口发往网关 53 端口的查询做 DNAT（`./bin/dns_takeover.sh`）。自动模式优先探测热点网关 53 端口，失败后尝试当前默认网络的系统 DNS。自动选择且热点未共享隧道时，对因 Fake-IP 被拒绝的上游暂避 5 分钟，切换出口网络后重新选择。冷却到期后重新选择上游，自检通过后才重新挂接。礼让时关闭监听和清除运行中的上游，60 秒后复查。
- 正常运行时每 10 秒检查一次。自检重试后仍失败、客户端上游交换连续失败 10 次、累计满 20 次且错误率达到 50%、DNAT 路径失效或无上游时撤销接管并按退避重试。挂接和出口切换时重新开始健康统计，旧网络迟到的交换只进入运行累计值。
- 按原查询类型及别名链终点判定正向应答。附带 SOA 的无数据应答按否定有效期缓存，过期不保活。命中否定缓存时，返回的 SOA TTL 不超过剩余有效期，别名记录保留各自的剩余 TTL。门户探测域名的首次应答和缓存命中均将正向及否定 TTL 限制在 2 秒以内，保留原先更短的有效期，过期不保活。

## 22. v5.24 本机带标签样本(DPI 3.0 地基)

由 dpid 在「追踪本机应用流量」(`run/self_capture.enabled`)开启时写入,只含本机流量:

- `run/label_samples.YYYYMMDD.jsonl`(本地日期,保留 7 天),每行:`{ts, pkg, uid, sni, ja4, alpn?, dport, quic, ech, partial, rip, rule_id?, rule_name?}`;`rule_*` 为写入时规则库按 SNI 的命中结果。
- `run/label_samples.YYYYMMDD.capped`:当天超过 20 MB 后出现,此后当天不再写。
- `run/label_samples.stats.json`:`{ts, since, day, written, deduped, dropped, skipped_system, skipped_empty, capped}`,每分钟更新,计数自写入器启动起累计。

- `run/self_fg.YYYYMMDD.jsonl`(v5.24.0-rc2):本机前台变化记录 `{ts, pkg, source(activities|window)}`,亮屏且开关开启时每 10 秒探测一次,只记变化,保留 7 天。
- `GET /api/dpi_eval?days=1|7[&refresh=1]`(v5.24.0-rc2,敏感只读):`{ok, generated_at, days, enabled, samples, apps, capped, skipped_system, sdk_samples, methods:{rule,fp,owner,combined:{samples,predicted,correct,coverage,accuracy,accuracy_na?}}, by_app:[{truth,name,samples,coverage,accuracy}], top_wrong:[{truth,name,pred,pred_name,n}], top_unknown:[{truth,name,n,snis}], fg_truth:{switches_24h,last_pkg,last_ts,source}, note}`。真值 = `data/pkg_app_map.json[pkg]`,不在表里为 `pkg:<包名>`;规则库命中广告 / SDK / CDN 类不计入预测(`sdk_samples`);owner 只算覆盖率。结果缓存 10 分钟并写 `run/dpi_eval.json`。
- 动作 `dpi_eval_clear`:删除 `label_samples.*`、`self_fg.*`、`dpi_eval.json`。

## 23. v5.25 变更

- `GET /api/dpi_eval`:`methods.*` 增加 `judged`(有标准答案且有预测的样本数,准确率的分母);顶层增加 `unlabeled`(包名不在对照表的样本数,只算覆盖率);`by_app[].accuracy_na` 表示该应用没有标准答案。规则库改从 `etc/dpi_rules.d`、`etc/dpi_rules.json` 读取(回退 `data/`)。
- `run/clock_state.json` 增加 `hwm_reset`(`auto_time` | `behind_6h`)、`hwm_reset_at`、`hwm_reset_from`。
- `GET /api/power`:`watchdog_pending` 在 `hotspot_off` 档为 120 秒(Go 版 watchdog 由网卡事件即时唤醒,轮询仅兜底)。
- `GET /api/run_status`(v5.25.0-rc2):`watchdog` 改为 0/1(按 pidfile + cmdline 判断),新增 `watchdog_kind`(go | shell)、`watchdog_pid`、`watchdog_hb_age`(Go 版心跳秒数,-1 = 不适用)。

## 24. v5.26 变更

- `GET /api/usage_month`:统计周期从**自然月**改为**计费月**(与设备配额同口径,数据源为 limitCtl 的月度累计 = max(防火墙计数器累加, DPI 历史合计));顶层新增 `period_start`(本计费月起点 unix 秒)。`devices.*.rx/tx` 字段不变。本计费月的 DPI 下限尚未算出时(刚安装 / 刚开始请求)回退为直接扫描 DPI 增量文件,周期同样是计费月,同样带 `period_start`;请求后下一轮(≤60 秒)即切到权威口径。设备卡「本月」、配额进度条、月度配额告警与此接口从此同源。
- `GET /api/proc_health`:改为 httpd 的 Go 实现(原为透传 `bin/rc17_process_health.sh`,该脚本已删除)。JSON 字段(schema_version / timestamp / status / detail / counts / pidfiles)完全不变,前端无需改动。
- `run/dpid_launcher.choice`:当前 dpid 守护者(`launcher` | `guard` | `supervisor` | `direct`),由 service.sh 在选定守护者时写入;sentinel 救命路径检测到 launcher 反复崩溃时改写为 `direct`。看门狗与 sentinel 都只认这一份;开机时(post-fs-data)清空,防止读到上次会话的旧选择。
- `run/proc_health.json`:导出诊断包时 httpd 预写的进程健康快照(与 `/api/proc_health` 同一份实现)。

## 25. v5.27 变更

**新接口(都是敏感读路径,含设备数据)**

- GET `/api/dpi_startup` → `{ok, shadow:true, learned:[{app_id, name, starts, tokens:[{t, f, feat?}], feat, usable}], events:[{mac, app_id, name, ts, score(0–100), matched[]}], stats:{samples_read, starts_learned, apps_usable, events_total, last_learn, imported}, thresholds:{…}}`。启动指纹影子运行:只产出事件(内存保留最近 200 个),不改任何连接归属 / 限速 / 限时。学习表 `data/startup_fp.json`(含增量游标)。
- GET `/api/fg_compare?days=1|7` → `{ok, days, engine("classic"|"hmm"), rounds, agree_rounds, agree_pct, device_hours, classic:{switches, short_segments, switches_per_hour, short_per_hour}, hmm:{同上}}`。小时桶存 `run/fg_compare.json`(保留 7 天,每分钟落盘);`*_per_hour` 按「有流量的设备 × 小时」折算;`short_segments` = 持续 < 30 秒就结束的前台段。
- GET `/api/dpi_rulepack[?summary=1]` → `{ok, sources:{auto_expanded:{rules,suffixes}, auto_promoted:{…}, user_custom:{…}, user_corrections:{domain, ja4}, fingerprints, startup}, exportable:{domain_rules, suffixes, fingerprints, startup}, imported:{同上}}`。
- POST `/api/dpi_rulepack` `{pack: "<规则包 JSON 文本>"}`(也接受直接是对象;Content-Type application/json + `X-HNC-CSRF: 1`,解包后上限 1,258,291 字节,写审计日志)→ `{ok, added:{domain_rules, suffixes, fingerprints, startup}, merged:{…}, unchanged:{…}, skipped:{<原因>: n}, conflicts:["后缀 → 已归 应用", …(≤ 20)], source}`;整包拒绝(format / schema 不对、条数超限)时 400 `{ok:false, error, report}`。跳过原因:`conflict`、`already_local`、`public_suffix`、`shared_apex`、`bad_suffix`、`bad_id`、`bad_category`、`bad_attach`、`bad_ja4`、`bad_qtp`、`bad_port`、`bad_alpn`、`bad_value`、`bad_token`、`too_few_tokens`、`bad_entry`。

- 读取摘要时先看 `storage_errors`、`source_error` 与 `activation_error`。旧件损坏、导出来源不完整、编译失败时不能据此推断已导入数量为零。使用 `GET /api/dpi_rulepack?recover=domains` 下载域名原件，也可指定 `fingerprints` 或 `startup`。明确清除前请保存需要的原件。
- 导入回执的 `preview` 和读取摘要的 `activation` 表示按当前目录编译的结果。`stored` 是已存规则数，`active` 是可采用数，`inactive` 列出未采用的 ID。`shadowed` 标明被覆盖等原因，`displaced` 列出本次替换影响的旧项。分类进程是否已重载还要单独确认。
- 自定义域名规则与导入分包独立保存。使用 `GET /api/dpi_rules?download=1` 单独下载 `99-user-custom.json`。配置保险箱不包含该文件。

**新动作**

- `dpi_fg_engine {engine: "classic"|"hmm"}`:写 `data/dpi_experiment.json` 的 `fg_engine`(保留文件其它键)。`hmm` 时 `/api/devices[].fg` 的前台应用 / 置信度 / since 与前台时间线改由 HMM 决定,`reasons` 多一条「HMM 后验 xx%」;`background` 仍为经典模型的。
- `dpi_rulepack_export {note?, include_imported?("1")}` → detail `{name, path, counts, bytes}`,文件写到 `exports/hnc-rulepack-YYYYMMDD-HHMMSS.json`,可经 `/api/exports/<name>` 下载。
- `dpi_rulepack_clear` 与导入共用锁和恢复日志，作为一笔操作删除 `etc/dpi_rules.d/_imported.json`、`data/fp_imported.json`、`data/startup_fp_imported.json`。

**规则包格式**（`format: "hnc-rulepack"`，`schema: 1`）

- 规则包包含 `created(YYYY-MM-DD), hnc_version, note, counts:{domain_rules, suffixes, fingerprints, startup}` 和以下三个列表。不含 MAC、IP、UID、包名、设备散列、`_evidence` 或秒级时间。若摘要中 `source_error` 非空，先恢复对应源文件再导出。
- `domain_rules[]` 包含 `{id, app, category, attach_to?, suffixes[], source, matchers?, do_not_attribute_to_app?, do_not_attribute_to_user_app?}`。后缀与精确域均计入 `counts.suffixes`。精确域使用 `matchers:[{type:"exact_domain", value}]`，只匹配域名本身。两种禁止归属标记均保留，排除规则的后缀用 `domain_suffix` 匹配器携带，只读 `suffixes` 的旧版接收端会忽略这些匹配器。
- `fingerprints[]` 包含 `{ja4, alpn, port, qtp?, app_id, app, category, purity, support, source, match_scope?}`。学习指纹按 JA4、ALPN、端口类（`443`、`80`、`other`）及可选 QTP 查询。手工纠正用 `match_scope:"ja4"`，端口、ALPN、QTP 均为空。旧包中标记为 `user_correction` 且上述三项均为空的指纹按此范围导入，其他缺少端口且范围不明的指纹跳过。
- `startup[]` 包含 `{app_id, app, category, starts, tokens:[{t, f}]}`。三类数据共用应用映射。导出允许连字符，手填 ID 若超出规则库字符集则映射为稳定的 `user_` 别名，空类别归为 `other`。导入域名写入 `_imported.json`，优先挂靠本机已有的目标应用，否则分配 `imp_` 前缀的独立 ID。长 ID 或名称占用时另行分配并在本机记录 `_origin_id`，转发时还原来源 ID。
- 导入还可在 `skipped` 中报告 `bad_matcher`（不支持的匹配方式）、`bad_fp_scope`（指纹范围不明确或矛盾）、`no_app`（禁止归属应用）、`id_conflict`（应用标识冲突）。

**已有接口 / 文件新增字段(只加不改)**

- GET `/api/dpi_eval`:新增 `quic:{samples, qtp_samples, fp_ja4_only:{coverage, accuracy, judged}, fp_with_qtp:{…}}`(只统计 `quic=true` 的样本)与 `startup:{days, apps_learned, switches, switch_hit, switch_rate, events, events_correct, event_accuracy, median_lag_sec, note?}`(按天交叉验证,用全部 ≤ 7 天样本,与 `days` 参数无关;不足 2 天只有 `note`)。`methods.fp` 现在「先 QTP 后回落」。
- GET `/api/dpi_fp`:`learned[]` 每条新增 `qtp`(空 = 旧版 / 非 QUIC 条目);`stats` 新增 `flows_attributed_by_qtp`。
- `run/dpi_flows.json` 每条、`run/label_samples.*.jsonl` 每行:新增可选 `qtp`(`qtp1_` + 12 位十六进制,只有 QUIC ClientHello 才有)。`data/fp_learned.json` 条目新增可选 `qtp`。
- 连接归属来源(`/api/connections` 等的 `app_src`)新增 `imported`(导入的规则包指纹)。
- 规则文件:规则可带 `_parent_rule_id`(挂靠到另一条规则);新出厂 bucket `46-v2fly-a.json`(顶层 `source` 标明数据来源)。

---

## 26. v5.28 变更

**新字段 / 新段(只加不改,影子运行的不改任何识别结果)**

- GET `/api/power`:新增 `watchdog_actions` 段 —— `{actions: {<动作名>: {calls, fails, last_rc, last_fail_at, total_ms, max_ms, hours: [24 个小时桶]}}, order: [动作名…(按 calls 降序)], stale: true?}`(文件超过 3 分钟未更新时 `stale: true`)。数据源 `run/watchdog_actions.json`(看门狗每分钟原子写)。
- GET `/api/connections`:规则库 / 指纹没认出应用的行新增可选 `cls_category`(视频 / 游戏 / 通话 / 音乐 / 下载 / 浏览 / 社交)与 `cls_conf`(0–1)。流量形状分类器(`flow_cls.go`),影子:不改归属与显示名;模型 `data/flow_cls.json`,自监督训练。
- GET `/api/devices[]`:`.fg` 新增可选 `engagement`("interactive" | "passive" | "background",当前前台应用的交互节拍,影子)。
- GET `/api/fg_timeline`:每段新增可选 `eng`(该段主导节拍);顶层新增 `engagement_mix: {interactive: 秒, passive: 秒, background: 秒}`。
- GET `/api/dpi_eval`:新增 `discover` 段 —— `{samples(参与的未知域名样本数), groups, avg_size, purity, completeness, hubs, variants: [{label("当前"|"更松"|"更紧"), window_sec, edge_threshold, hub_degree, samples, groups, avg_size, purity, completeness, hubs}], note}`。共现聚类核心复用 `output.ClusterUnknowns`(与线上同一套规则),真值 = 样本包名;参数对照只展示不自动改。
- GET `/api/dpi_eval`:新增 `flow_cls` 段 —— `{samples(考题数), train_samples, classes, model_acc, manual_acc, manual_samples, note?}`。时间切分(今天之前训练、今天考题),manual_* 是 `flow_shape.go` 手工判类映射到大类后的对照;样本不足(每类 < 50)时只有 note。
- `GET /api/discover` 的 `apk_scan` 包含最近一次完整枚举的 `generated_at`（Unix 秒）、`app_count`、手动请求是否排队 `requested` 和上次枚举未完成的标志 `stale`。安装目录暂不可读时保留旧索引，在约 10 分钟后重试，手动扫描可提前触发。完整枚举得到 0 个应用时允许清空索引。
- GET `/api/discover`:每组新增 `suggest` —— `{name, conf("low"|"medium"|"high"), conflict: true?, pkg?, sources: [{src("apk"|"startup"|"cert"|"ja4"|"domain"), name, basis}]}`。来源优先级 apk > 启动指纹 > 证书 > JA4 > 主域;多来源一致 → 置信叠加,分歧 → 取更可信并标 conflict。旧的 `guess` 保留,前端优先用 `suggest`;确认动作不变,仍需用户点。

**新文件 / 新脚本(非 API)**

- `bin/hnc_proc.sh`:service.sh 引入;`pid_matches <pid> <关键字>` / `pidfile_pid_matches <pidfile> <关键字>`(读 `/proc/<pid>/cmdline,与 Go 侧同口径),哨兵判活先查 pidfile,失效才退回 pidof / ps 兜底。
- `bin/pitfall_lint.sh` + `bin/pitfall_lint.allow`:五条老坑规则(时区 `tzlocal` / toybox grep BRE `\|` / 进程检测 `pidof`+`ps|grep` / 告警直写 `alerts.jsonl` / `json_escape` 的 Tab),存量白名单只拦新增;`bin/ci_preflight.sh` 调用,失败即 preflight 失败。
- `run/watchdog_actions.json`:看门狗动作记账(见上)。
- `data/flow_cls.json`:流量形状分类器模型(30 分钟重训,原子写)。

**看门狗节奏变化(不影响 API)**

- 能力探测:启动首轮 / 网卡变化 / ≥ 6 小时一次(Go 侧 `capProbeGate`,与 `capability_probe.sh` 的 6h 节流双保险)。
- 健康且不在恢复期:`httpd_drift` 5 分钟一次、`tc_uplink_healthy` 3 分钟一次(不健康 / 刚恢复照旧每轮);`check_health` 仍每轮。

## 27. v5.29 变更

**新 action**

- `compat_report`(无参数):生成 `exports/hnc-compat-YYYYMMDD.json` 并返回 `{name, path, summary:{ok,warn,fail}}`。白名单收集(模块版本 / Android 三键 / 内核 / root 方案 / capabilities / qdisc_caps / offload 三键（报告沿用 `mode`、`state`、`fallback`，优先取 `offload_state` 与 `fallback_active`，缺失时才读旧键） / dpid 选择 / 自检状态计数 / 看门狗动作摘要);**不含** MAC / IP / SSID / 密码 / 设备名 / 序列号 / IMEI / token(测试断言)。文件出现在 GET `/api/exports`。
- `capture_record {minutes}` 接受 1 至 30 分钟，默认 10 分钟。回执 `requested:true` 表示已提交，重复调用沿用同一请求和时长。dpid 空闲时每 10 秒检查请求。显式禁用或配置损坏时拒绝录制。暂时没有采集来源时最多等待一个请求时长，来源就绪后才开始计时。
- `capture_record_stop` 无参数。未领取时可直接撤回并返回 `cancelled:true`。已领取时同时撤回排队项并通知当前会话，返回 `stopping:true`。录制中每 2 秒检查停止条件。仅在收到 `saved` 回执后才确认正式导出。

**新字段 / 新段**

- GET `/api/health`:
  - `rollback` 为 `null` 或 `{record_id, rolled:true, from, to, reason, at, action, acknowledged, pinned}`。其中 `action` 取 `rolled_back`、`recorded_only` 或 `no_snapshot`。完成回退时，`reason` 中的 `config_restore` 分别以 `restored`、`absent`、`skipped` 表示配置已恢复、没有快照或已跳过。旧回执可能未注明。
  - `capture_rec` 合并当前命令与录制器的 `run/capture_rec/status.json` 回执。`state` 可能为 `idle`、`queued`、`starting`、`waiting`、`recording`、`stopping`、`cancelled`、`saved`、`rejected`、`failed` 或 `interrupted`。录制中包含 `recording:true`、`started_at`、`minutes`、`bytes` 与 `path`。保存成功返回 `name`，失败或中断返回 `reason_code` 与 `error`。未读到有效状态时继续查询，不能据此认定已停止。
  - `/api/exports` 同时识别旧录制名 `rec-YYYYMMDD-HHMMSS.pcap` 和带独立数字编号的 `rec-YYYYMMDD-HHMMSS-编号.pcap`。未确认完整性的 `.interrupted` 文件隔离在下载白名单外，参与导出目录轮转。
- POST `/api/rollback_ack` 以 `{"record_id":"所见编号"}` 确认当前横幅，成功返回 `{"acknowledged":true,"record_id":"所见编号"}`。重复确认同一条返回 200，编号已过期或缺失则返回 409，请刷新后重新确认。`data/rollback.ack`（0600）中的编号必须与当前回执一致，确认不会解除版本固定。旧回执以文件摘要生成编号，旧空确认文件需重新确认。
- `run/watchdog_actions.json` 顶层新增 `native_mismatch`(对象,键 = 检查项 probe/health,值 = 24 小时内对照不一致次数)—— 进 `/api/power` 的 `watchdog_actions` 段与自检「看门狗动作」行。
- 新动作名进记账:`offload_guard_plan`(M3 调度,含 30 秒超时与进程组击杀)。

**自检(报告)新增行**

- 「升级状态」(`rollback`):未回滚 = 正常;回滚未确认 = 警告(提示确认横幅 + 导出诊断包);已确认 = 正常。

**开关文件清单(全部「存在即生效」,删掉即恢复)**

- `run/wd_native.disabled`:看门狗四项检查退回纯 shell 路径(对照机制也停)。
- `run/wd_m3.disabled`:Go 看门狗不接管 offload / clsact 调度,service.sh 下次开机照旧拉两个 shell 守护。
- `data/rollback.disabled`:回滚只记录(`recorded_only`)不执行。
- `run/capture_record.request` 保存录制分钟数，dpid 原子改名为 `run/capture_record.claimed` 后核对来源。`run/capture_record.stop` 表示撤销或停止。领取标记保留到最终回执写完。

**行为变化(不影响 API 形状)**

- 看门狗 probe / check_health / httpd_drift / tc_uplink_healthy 的判断改 Go 原生(`nlroute` netlink 只读 + iptables `-S` 直接 exec);每 30 分钟跑一次 shell 版对照,不一致以 shell 为准并计 `native_mismatch`,连续 3 次该项退回 shell。原生全绿时动作调用的预算:sh ≤ 70 次/小时。
- `service.sh`:Go 看门狗在时写 `run/offload_guard.owner=watchdog`,不再拉起 `hnc_offload_guard.sh daemon` / `hnc_clsact_watchdog.sh` 常驻循环;`hnc_offload_guard.sh` 的 `daemon` / `ensure_daemon` 认 owner 文件让位。cleanup 停止时清 owner。

## 28. v5.30 变更

**新 action**

- `app_qos_set {mac, enabled}`:设备「按应用分优先级」(应用感知 QoS 初版)。`enabled` 接受 true/1/on/yes / false/0/off/no。开启时:`tc_htb=false` → `unsupported`;该设备开着延迟 / 抖动 / 丢包 → `conflict`(两者都占用下行叶子队列);没有 mark_id 先 `apply_device_rule.sh alloc_mid`。写 `rules.json` 设备项 `app_qos`,并写 `run/app_limit.dirty` 让看门狗 3 秒内下发。
- `delay_set`:设备开着 `app_qos` 时设置非零延迟 / 抖动 / 丢包 → `conflict`(反方向互斥)。

**新字段**

- GET `/api/online_hours`:新增 `online_min`(按天在线分钟);`hours` 改为分钟 / 60 向下取整(不再「有一行就是 1 小时」)。见 §4.2。
- GET `/api/devices`:设备项新增 `app_qos`(来自 `rules.json`;缺省 = 关)。设备的 `hostname` 若是垃圾名(`null` `(null)` `nil` `none` `(none)` `undefined` `unknown` `localhost` `localhost.localdomain` `*` `-`、空、纯数字,大小写不敏感)且不是手动命名,则不输出 `hostname` / `hostname_src`(退回 dpid 识别名 / 厂商 / MAC);`ident.hostname` 同样过滤。
- GET `/api/discover`:组新增 `shared`(`[{suffix, reason:"list"|"freq", hits, label:"公共服务"}]`,与组强共现的公共 DNS / CDN / 对象存储 / 支付 SDK,只作附属证据);组的 `suffixes` / `domains` / `members` 不再含这些域名,剔完没有自己域名的组不出现;证书不作依据时新增 `cert_unused`(原因文字)。`dpi_discover.json` 顶层新增 `shared_infra`(dpid 判出的共享域,freq 的带 `since`)。
- `run/watchdog_actions.json` 顶层新增 `m4_checks` / `m4_mismatch`(设备发现影子的比对轮数 / 不一致轮数,同一差异连续 2 轮才计);自检「看门狗动作」行的说明里显示,只观察、不改状态。明细(含 MAC)在 `run/m4_shadow.json`,不进兼容性报告。
- 看门狗动作记账新动作名:`m5_spawn_launcher` / `m5_spawn_dpid` / `m5_rescue`。

**开关文件清单(全部「存在即生效」,删掉即恢复)**

- `run/wd_m5.disabled`:dpid 守护退回 v5.29 —— 开机三选一(C launcher / shell guard / Go supervisor),哨兵判 dpid / launcher 并负责救命路径;看门狗按 choice 四路监管。哨兵每轮读开关,开机选择下次开机生效。
- `run/wd_m4_shadow.disabled`:看门狗不跑设备发现影子比对(C 模式下才跑;Go 模式下影子本来就停)。
- (内容开关,不是存在开关)`data/m4_owner`:设备发现的写者,`go` / `c` 双向;文件不存在 = 默认 `go`(rc);内容不认识 = 默认 + 一行日志;约 60 秒内生效,切换「先停后起」。生效值每轮落到 `run/m4_owner.current`。
- `run/wd_m4_drill`:Go 写者演练模式 —— 只写 `run/devices.go.json`(全字段影子比对用),不碰 `data/devices.json`。

**v5.31.0-rc1 动作统计与设备发现**

- `run/watchdog_actions.json` 顶层新增 `m4_owner`(`"go"` / `"c"`,当前写者)、`m4_go_writes` / `m4_go_write_fails`(Go 写者写出 / 失败次数)、`m4_switches`(写者切换次数,含审查加的每轮纠偏);自检「看门狗动作」行显示「设备发现:Go 版 / C 版(开关 data/m4_owner; Go 写 N 次 / 失败 N 次, 切换 N 次)」。只读快照,不参与动作合计。
- hotspotd 控制接口在 Go 模式下的行为:`REFRESH` / `SIGUSR1` → touch `run/devices.refresh`(Go 写者 200ms 内全量扫一次并写);`STATUS` 追加 ` discovery:0`,`devices:N` 从 `devices.json` 数;`GET_DEVICES` / `OFFLOAD_*` 不变。Go 写者每次落盘在 `run/m4_go_write.log` 记一行时间戳。
- (配置项,不是开关文件)`rules.json` 设备项 `app_qos: true`:按应用分优先级;缺省 = 关。

**新文件**

- `data/dpi_rules.d/shared_infra.txt` → 运行目录 `etc/dpi_rules.d/shared_infra.txt`:共享基础设施名单(每行一个后缀,`*` 只在一个标签内通配)。规则加载器只读 `*.json`,不受影响。
- `run/app_qos.plan` / `run/app_qos.state` / `run/app_qos.sig`:应用感知 QoS 的计划 / 已下发设备 / 计划签名(看门狗与 `bin/apply_app_qos.sh` 之间)。
- `run/m4_shadow.json`:设备发现影子最近一轮明细。

**行为变化(不影响 API 形状)**

- dpid 守护链 4 层 → 2 层(M5):开机只选 C launcher,不能用就 direct(看门狗直拉 dpid);哨兵不再判 dpid / launcher;「launcher 坏了 → 直拉 dpid」救命路径在看门狗(同时看 `launcher.log` 与 `dpid_guard.log`,日志须是 10 分钟内写过的)。判活 pidfile + `/proc/<pid>/cmdline`;拉起冷却 30 秒起、拉起后 2 分钟内又死则翻倍,封顶 8 分钟。
- 应用感知 QoS 关闭(默认)时,tc / iptables 命令与 v5.29 逐条一致;开启的设备下行 class 下挂 3 个子 class(位分配与号段见 `docs/CODEMAP.md` §5.5)。`tc_manager.sh` 对这些 class 跳过叶子操作(下行延迟 / SQM 不生效,上行照常),新子命令 `ensure_class <iface> <mark_id> <ip>`。

## 29. v5.33 变更(重复实现只留一份)

**删除(API 形状不变,只是这些开关 / 字段 / 文件不再有人读写)**

- 开关:`data/m4_owner`(设备发现写者 go / c)、`run/m4_owner.current`、`run/wd_m4_drill`(演练写者 → `run/devices.go.json`)、`run/wd_m4_shadow.disabled` 与影子明细 `run/m4_shadow.json`、`run/wd_m5.disabled`(dpid 守护退回 v5.29 三选一)。post-fs-data 开机清掉旧版本留下的这些文件。
- `run/watchdog_actions.json` 顶层不再有 `m4_owner` / `m4_switches` / `m4_checks` / `m4_mismatch`;只剩 `m4_go_writes` / `m4_go_write_fails`。自检「看门狗动作」行显示「设备发现(Go 看门狗): 写 N 次 / 失败 N 次」。
- `run/dpid_launcher.choice` 只认 `launcher` / `direct`;旧版留下的 `guard` / `supervisor` 按缺失处理(launcher 二进制在就按 launcher)。`bin/capability_probe.sh` 的 `selected_launcher` 只报 `c_launcher` / `direct` / `unknown`。
- shell 扫描兜底的 `run/hostname_cache`、`run/detect.pid` 不再生成。

**hotspotd 控制接口(`run/hotspotd.sock`)**

- 只剩硬件加速兜底 + 控制接口,不再发现设备。`GET_DEVICES` 原样回 `data/devices.json`(Go 写的);`REFRESH` / `SIGUSR1` → touch `run/devices.refresh`;`STATUS` → `running:1 devices:N pid:P`(`N` 数 `devices.json`,不再追加 ` discovery:0`);`OFFLOAD_*` / `QUIT` 不变。旧参数 `--no-discovery` 照收、无作用。

**`device_detect.sh`**

- `scan` 把 `<pid>-<秒>` 写到 `run/devices.refresh`。Go 写者全量扫描并发布设备表后把同一标识写进 `run/devices.refresh.ack`。等待约 2 秒后仍未确认时，旧命令继续向标准输出写已有名单数量，并在标准错误提示等待回执。写入请求失败则以非零状态退出。
- WebUI 的 `refresh` 动作使用 `scan --request <标识>`。脚本返回 `verified <数量>` 或 `pending <数量>`，HTTPD 独立核对回执与本次标识。
- `daemon`:只拉起 hotspotd,不再有 shell 轮询;`status`:hotspotd 不在时输出 `hotspotd not running`(原 `shell_daemon pid=…`)。`list` / `iface` / `count` 不变。

**`/api/proc_health`**

- `counts.dpid_guard_main` / `dpid_guard_total` 改数 C `hnc_launcher`(字段名不变;launcher 多由看门狗拉起、父进程不是 1,所以不按 PPID==1 数)—— 原来数的是 shell guard,launcher 在跑也报 0。两个 launcher 同时在 → `warn`「hnc_launcher 重复」。前端标签「guard」改「launcher」。

**`hnc_dpid`**

- 删 `-write-blind-state` / `-blind-iface` 参数(只有已删的 shell guard 用)。


## 30. v5.33.0-rc2 变更(继续只留一份)

**httpd 远程端口与启动参数**

- `hnc_httpd -bind` 默认 `auto`:`rules.json` 的 `remote_enabled=true` 时监听 `0.0.0.0:8443`(+ `:8080` 跳转),false 时关;也可 `-bind <私网 IP>`(同样跟随开关)/ `-bind none`(从不开)。10 秒看一次 `rules.json`(mtime + size 没变不重读;读坏 / 读不到沿用上次结论);监听失败只记日志、下一轮重试(不再退出进程)。
- action `remote_enabled_set`:写完立刻生效(几秒内),提示文案改为「几秒内远程 URL 可访问 / :8443 关闭」。
- service.sh 与看门狗拉 httpd 的参数相同:只有 `-hnc-dir`。`run/httpd_bind_ip`、`run/httpd.wanted` 不再有人读写(post-fs-data 开机清掉)。

**看门狗(`run/watchdog_actions.json`)**

- 顶层 `native_mismatch` → `native_unknown`(规则健康检查判不了、那一轮跳过的累计次数,看门狗启动以来)。自检「看门狗动作」:偶发只在 Detail 提一句,≥ 10 次标黄并给处理办法。
- 新动作名 `iface_detect`(探测结果陈旧时跑 `hnc_iface.sh get`,rc 1 = 热点没开,不算失败);不再有 `probe_hotspot` / `check_health` / `httpd_drift` / `get_iface` 四个动作(`watchdog.sh action` 对它们退 64)。
- 开关 `run/wd_native.disabled`、`run/wd_m3.disabled`、`run/offload_guard.owner`、`run/offload_guard.pid`、`run/clsact_wd.pid` 删(开机清掉)。

**offload / clsact**

- `bin/hnc_offload_guard.sh` 只剩单次子命令 `plan` / `apply` / `restore` / `mode` / `clsact_wanted [iface]` / `clsact_repair [iface]`(`daemon` 回 usage);`bin/hnc_clsact_watchdog.sh` 删。action `clsact_repair` 走 `clsact_repair`;`clsact_check` 的「有人在管」看 Go 看门狗。
- `/api/config` 不再有 `clsact_bpf_enabled`(只有 `clsact_bpf_mode`);action `clsact_bpf_enabled_set` 删(用 `clsact_mode_set`)。`rules.json` 里的旧键开机一次性迁成 `clsact_bpf_mode`(true → on,否则 auto;已有 mode 保留)后删除。

**JSON 工具**

- `bin/hnc_json`:新类型 `auto`(true/false → bool、null、数字 → num、其余 str;str 丢弃 \b\f\n\r\t 以外的控制字符);新命令 `del-device <file> <mac>`、`replace <file>`(新内容从 stdin,先校验;现有文件坏了也先备份再替换);`set-device` 没有 `devices` 对象时自建;删 `token-revoke` / `token-revoke-all` / `set-map-field`。锁只有 `run/json.lock`(删 `run/hnc_json.lock`)。
- `bin/json_set.sh`:删 `cfg_set` / `cfg_get` / `device_patch`(多字段写用 `json_set_batch.sh device <mac> <k> <v> …`);hnc_json 失败 = 命令失败(读命令 rc 3 = 键不存在照旧当空答案、退 0)。`json_doctor.sh restore` 走 `hnc_json replace`。
- `/api/sla` 删 `json_legacy_fallback_count`;`bin/json_legacy_fallback_status.sh` 删;`json_health_panel.sh` 输出删 `legacy_fallback` 段。

**DPI 规则**

- 删 `data/dpi_rules.json` 与运行目录的 `etc/dpi_rules.json`(开机清掉):规则只来自 `etc/dpi_rules.d/*.json`。`dpi_rules_import.sh`:删 `--install-default`;`--export` 只导出用户导入的规则(`99-user-custom.json`),没有就导出空规则集。

**其他**

- `/api/run_status` 的 `watchdog_kind` 只有 `go` / 空(不再有 `shell`)。
- `/api/stats?source=` 只有 `legacy`(`dpi` / `shadow` 按 legacy 处理);httpd 不再内嵌旧版远程界面,`/static/` 路由删除,磁盘页面读不到时 `/` 回 503。
- `run/activity.json` 的 shell 新鲜度上限 180 → 120 秒(与 Go 一致)。

## 后台更新限幅

`GET /api/v6/update_leash` 返回最近一次后台采样和规则核验结果。页面读取不会主动采集连接表或改动队列。每个会话由设备 MAC 和规范化域名组共同标识。默认累计下行满 200 MiB 后，同一热点上符合条件的更新共享 1500 kbps 上限。

| 字段 | 读法 |
| --- | --- |
| `sessions[].accounting` | `available` 表示有完整计数，`partial` 时 `down_bytes` 仅为下界，`unavailable` 表示没有可信计数。后两种情况下剩余额度未知，应忽略 `grace_remaining_bytes`。 |
| `sessions[].rate_available` | 为真时才可读取 `down_bps`。该字段沿用每秒字节数，显示 Mbps 时乘 8 再除以 1000000。 |
| `sessions[].owner_verified` | 表示全部当前地址对都归该设备所有。展示用的 `src_ip` 只取一个地址，可为 IPv6。 |
| `sessions[].applied_verified` | 表示本行队列与标记均核验成功，`applied_kbps` 为共享上限。批次核验数见 `applied_count`。 |
| `sessions[].state` | `waiting_resume` 表示保留续传累计，当前没有可标记目标。非暂停会话空闲满十分钟后清除累计和本次放行。 |
| `pause_available`、`pause_error`、`sample_error` | 连接封锁配置不可读时暂停状态未知。连接表读取失败或不完整时，未读到的连接保留计数基线，不能据此判定断开。 |

`POST /api/v6/update_leash` 支持 `config`、`bypass_once`、`pause_update` 和 `resume_update`。操作单个会话时一并发送 `session_key`、`mac` 和 `dst_host`。持久暂停只认领 `owner=update_leash` 的原始规则，同名手动标签不会转为暂停。

解除时先核对回执中的动作、目标、`paused`、`pause_changed` 和实际变更的 `changed_targets`。只有 `steps.config` 与 `steps.firewall` 均为 `verified`、`coverage_known` 为真且 `covering_rules` 为空时，才能确认本组规则已解除且未发现其他覆盖。上级域名规则可能仍然匹配，页面会标明来源。若回执包含 `session_end_reason=idle_expired`，表示原会话已过期。仅有暂停记录而无下载时返回 `rule_only`。这两种情况都允许会话行消失。

## 模块更新（v6.1.1 至 v6.2.0 候选）

`GET /api/module_update?channel=stable` 需要正常面板鉴权。仅支持 `stable` 和 `dev`，默认稳定版。显式点击检查才由后端读取 GitHub 上的固定清单，返回当前版本与可用版本、版本号、发布页和适配当前架构的安装包链接。未知通道返回 400，网络或清单校验失败返回 502。此接口不传递管理密钥，不下载或安装模块。

响应中的 `rollback` 与同一服务的 `/api/health` 同义。已回退到当前运行版本且仍固定时，若候选版本码恰为上次失败码，发布页与安装包链接均为空。横幅是否已读不改变此判断，其他版本仍按通道正常检查。

| 通道 | GitHub 清单 | 内容 |
| --- | --- | --- |
| 稳定版 | [main/update.json](https://raw.githubusercontent.com/lcx08091-source/hnc-v6/main/update.json) | 正式版 |
| Dev | [dev/update-dev.json](https://raw.githubusercontent.com/lcx08091-source/hnc-v6/dev/update-dev.json) | 已发布的 Alpha、Beta、RC 或最新正式版 |

浏览器只保存当前面板的检查偏好。支持本机桥接的 ARM64 管理器可在用户额外点击订阅按钮后调用 `./bin/hnc_update_channel.sh`，仅替换官方模块的 `updateJson` 字段。32 位 ARM 保持手动更新。没有用于更改订阅的 HTTP 写接口。

### 维护更新通道

1. 发布提交中让 `update-dev.json` 对应 `module.prop` 的版本、版本号和 ARM64 资产名。预发布沿用现有 `-alpha.N`、`-beta.N`、`-rc.N` 标签，保持稳定版 `update.json` 不变。正式版同时更新两份清单。
2. 先推送 `release/<完整版本标签>` 触发构建。确认 GitHub Release 对应正确提交、两个 ABI 安装包与校验文件齐全后，再将 `dev` 快进到已发布提交。不要向订阅分支提前发布未构建的下载地址。
3. 正式版同时更新 `main`。若 Dev 有更新的预发布版，保留更高的版本号。切换通道不会自动降级已安装的模块。

## 本机功能 v6.3.0-rc.4

下表中的 POST 仅限已通过鉴权的本机回环请求。使用 JSON，沿用面板的写请求保护。出现 `409` 时先核对操作状态或重新读取版本。遇到 `429` 请等待冷却，断线后不要自动重放测量、试发或配置写入。

| 路径 | 方法及请求体 | 行为 |
|---|---|---|
| `/api/radio/assess` | POST `{}` | 读取可见缓存，区分服务记录、邻区和时效 |
| `/api/radio/survey` | POST，分步确认见下文 | 单次刷新或搜索，支持取消 |
| `/api/radio/capabilities` | POST `{}` | 按需读取当前订阅可见的 Android 制式能力和策略。高通的基带频段结果单独显示，不归给某张卡 |
| `/api/radio/quality` | POST `{}` | 发起一次时延检测，须用户主动操作，最小间隔 15 秒 |
| `/api/radio/preference` | POST，按卡流程见下文 | 核对用户许可、系统设置、试用或恢复。只接受 `op` 和必要的 `token` |
| `/api/radio/lock` | POST，按卡流程见下文 | 按设备能力核对并试用一项频段、频点或小区策略，或核对并恢复本模块的待处理试用 |
| `/api/hotspot_features` | GET，或 POST `feature`、布尔值 `enabled`、`revision` | 读取状态或保存 `usb`、`perf` 的意愿。以回读的运行状态核实是否生效 |
| `/api/notifications` | GET，或 POST `config` 和 `revision` | 读取或保存系统通知配置。使用刚读取的版本，配置冲突时重新核对 |
| `/api/notifications/test` | POST `revision`，兼容旧版 `{}` | 仅试发固定内容。核对 `result` 和手机通知栏，接口请求完成不能证明横幅可见 |

### 按卡试用与恢复

仅手机本机经授权的 WebUI 使用。POST JSON，不缓存，禁用自动重放。票据只在当前交互内使用，不在 URL、日志或浏览器持久存储中传递。一次只允许一项试用。HTTP 200 仍需核对返回对象内的状态。`conflict`、`recovering`、`unavailable` 均不能当作写入成功。

**用户制式**　`/api/radio/preference` 请求体最多 1024 字节。

1. `{"op":"state"}` 读取 `preference`。读取 `cards.active`、`cards.default` 和 `cards.slots`。角色值 0 表示未知，槽位为 1 或 2。按 `known`、`lte`、`nr`、`state` 显示。`can_probe` 仅允许核对选网能力。`check` 做只读核对，`settings` 只请求打开系统设置。Android 10、11 使用旧的首选模式读数，不授予按卡写入。
2. 仅在选中卡存在独立 `token` 时二次确认，在 60 秒内向同一路径发送 `{"op":"disable_nr","token":"…"}` 或 `allow_nr`。不用槽位参数替代令牌。仅修改 USER 的 NR 位，保留其他许可。`trial` 表示读回目标偏好，不能据此断言实际驻留。
3. 读取新返回的试用令牌。按 `can_restore` 和 `can_keep` 提交 `restore` 或 `keep`。使用 `state` 复核 `restored`、`kept` 或仍在恢复。响应中的 `preference.lock` 代表另一路试用，恢复须使用下面的接口。

**选网试用**　`/api/radio/lock` 请求体最多 4096 字节。响应为 `ok`、`detail`、`lock`。不接受任意命令、原始掩码、订阅号或外部规则清除请求。

| 动作 | 请求及校验 |
|---|---|
| `state` | 无其他参数。查询仍在运行的试用或最近结果，`idle` 仅表示当前无待恢复试用 |
| `probe` | `slot` 为 1 或 2，可显式指定 `backend` 为 `qmi` 或 `android`。每条路径冷却 3 秒。仅当 `state=ready` 时使用 `options` 或 `ranges`，读取所选卡的 2 分钟票据。不要自动切换后端重试写入 |
| `observe` | 仅在高通 `can_read_rf=true` 时手动传 `slot` 和 `token`。间隔至少 3 秒。需机主解锁、无通话、系统定位和权限。`observed` 返回 `rf.lte` 和 `rf.nr` 两个已去重的频段号数组，最多一个可为空。无频点、PCI 或订阅标识。不选频、不续票、不主动搜网 |
| `serving` | 仅在高通 `can_measure=true` 时手动传 `slot` 和 `token`。与 `observe` 共享 3 秒间隔。需定位和权限，核实当前上网卡、数据连接与制式。`measured` 返回 `rat`、`sample`、`seconds`、可选 `receipt_only`。最长 30 秒，受选卡票据剩余时间限制。无小区原值，重测使旧结果失效 |
| `review` | 与 `apply` 参数相同，复用相同的目标校验。`reviewed` 只表示草稿符合这次核对的范围。`409` 且 `lock.state=invalid` 时可在原票据有效期内修改参数重试。不占用写入、不刷新基线、不续票 |
| `apply` | 传 `slot`、`token`、一个 `family` 和对应参数。频段用 `lte`、`sa`、`nsa` 或系统选网的 `nr`，传 `bands` 非空子集。单频点用 `lte_channel` 或 `nr_channel`，传 `band`、`channel`。高通 `lte_pci` 和 `nr_pci` 另传 `pci`。高通 NR 还需 `scs`，单位 kHz，频点按 SSB 核对。允许的组合以本次核对为准 |
| `extend` | 仅传当前试用 `token`。`can_extend` 为真时可延长一次，重新回读并更换令牌，不重复下发策略 |
| `restore` | 仅传当前试用 `token`。只撤销仍可归属当前记录的修改。以 `restored` 判断设置已回读 |
| `recheck_external` | 仅在 `recovering` 带有 `can_recheck_external=true` 时由机主点「只读复核」。传当前恢复 `token`。不发送设置、撤销或解锁指令。连续两次核对原卡与原策略后可签发新的 `external_review`，仍需机主单独确认 |
| `finish_external` | 仅在 `recovering` 携带 `external_review` 时可见。用户通过厂商工具独立确认恢复后，传 `token`，值取自本次 `external_review`。常规试用令牌无效。重新核对两轮后可返回 `ended_external`，只表示停止 HNC 恢复，不能作为已解锁证据 |
| `acknowledge` | 仅传 `notice`。用于本机用户已独立核对网络后关闭 `unconfirmed` 提醒。试用令牌和服务重启前的编号无效。关闭提醒不向基带发送指令，也不证明已解锁 |

**从当前小区选择**　`review` 和 `apply` 使用 `slot`、`token`、`sample` 及 `family`，不附带手填参数。`rat=lte` 只允许 `lte_pci`，`rat=nr` 允许 `nr_channel` 或 `nr_pci`。原锁查询只有回执时，在独立风险确认后仅 `apply` 追加 `accept_unknown:true`，不可延长。进入试用前后重查服务参数，`service_match` 仅指试用开始时参数相符。采样失效、切卡、同频换 PCI 都要重新核对。`receipt_only` 不表示空锁。

**撤销回执**　精确目标已核实、撤销获确认、随后两次查询仍只有回执时返回 `unconfirmed`。手动恢复可返回 HTTP 409，随后读取 `state` 时同一提醒可返回 HTTP 200，也可查看 `preference.lock`。它在本机保留至主动关闭，只有 `notice` 凭据，不再携带可恢复的目标。没有核实过目标或缺少撤销回执时可能仍为 `recovering`，不得把它当成可关闭的提醒。

**丢失回执**　对 5G 旧锁仅有回执的当前小区试用，若自动核对已结束且两轮仍与原始仅回执状态一致，`external_review` 允许机主确认已独立恢复。该凭据只在内存中有效，新的恢复操作或重启使其失效。签发、只读复核和提交各连续读取两次。两次都须确认活动数据卡仍是试用开始时的卡，默认数据卡可以不同，但两轮之间及签发至提交期间不得变化。基带数据订阅和类型须与试用前一致，有读数时还须与对应的 Android 数据角色相符。活动卡不明，或原订阅、原策略、上网卡或返回类型核对不符时，保留记录并允许重新只读复核。普通恢复仍按原订阅执行。这条路径不会下发选网命令，禁止自动调用。通话或读取中断时凭据作废，可手动只读复核。普通 `state` 不会启动基带重查。`ended_external` 会作为近期结果短暂保留，不能据此判断已解锁。

频段列表与频点范围分开判定。`options.lte/sa/nsa` 或 `ranges.lte/nr` 为当前可比较的列表，不可按硬件全集补齐。频点与 PCI 使用 `targets.lte`、`targets.nr` 及高通的 `targets.scs`，后者按频段号返回 kHz 列表。读取精度不足或锁状态未知时相应候选可为空。旧后端缺少 `targets` 时请更新后端，不根据频段号猜测频点。`probe`、`observe`、`serving`、`review` 均不下发选网设置。

`preference.recent_lock` 最多保留约一分钟的最近结果，新的频段核对或服务重启可清除它。它不带写入票据。忙时 `409` 且 `error=busy` 可稍后重读状态。WebUI 仅对状态读取做有限重试，网络超时不重放写入。

`trial` 的 `seconds` 为剩余秒数。用户偏好与选网试用默认约 60 秒。守护任务在原目标数据卡持续报告断开时提前尝试恢复，无法核对时提示在本机重查。确认未派发时不回写，发出后丢回执时先读回。`409` 后检查状态，`429` 等冷却，权限错误先重新核对本机授权。不要把选网回读成功当作小区锁定、解锁或移动数据已经恢复的证明。

### 单次小区查询

1. 发送 `{"op":"prepare","kind":"refresh"}`，搜索周围网络改用 `scan`。核对动作、当前使用条件和用户确认后再继续。
2. 30 秒内使用返回的令牌发送 `{"op":"run","token":"…"}`。两次采样至少间隔 15 秒，两次搜索至少间隔 2 分钟。成功时读取 `survey`，不要据此推断全部基站或最高网速。
3. 离开或用户取消时发送 `{"op":"cancel","token":"…"}`。`cancel_requested` 只表示已请求中止。丢弃过期回调，不复用旧令牌或把取消显示为测量成功。

真机条件、证据与恢复步骤见[手机验收指南](ANDROID-v6.3.0.md)。
