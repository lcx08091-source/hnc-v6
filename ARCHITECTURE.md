# HNC 内部架构手册

> HNC 6.2 系列的模块边界、状态流转和数据面约束。实测范围见 [开发记录](docs/WORK-v6.2.0.md) 与 [兼容性矩阵](COMPATIBILITY.md)。

**版本**: {{VERSION}} <!-- ./bin/inject_version_to_docs.sh 打包阶段自动注入, 仓库内切勿手改实值 -->
**最后更新**: {{DATE}}

## 6.2.1 运行路径

从一次实际操作可以追到以下责任边界。模块目录放随包发布的程序和默认资源，`/data/local/hnc/` 保存运行数据。手机现场步骤见[真机验收](docs/ANDROID-v6.2.1.md)。

| 环节 | 入口与责任 | 复核要点 |
|---|---|---|
| 安装与开机 | `customize.sh` 判定架构，`post-fs-data.sh`、`service.sh` 处理启动准备，`hnc_launcher` 拉起进程。`hnc_watchdog` 巡检存活与恢复。 | 清理失败保留原因，区分网页热重启、手动恢复与整机升级回退。 |
| 设备和接口 | `hotspotd` 接收链路与邻居变化，控制面读取设备状态及上游信息。 | 截断的链路事件需重探。上游依据可用默认路由，接口存在与规则命中分别验证。 |
| 管理面 | 管理器内嵌页与配对浏览器使用 `webroot`。`hnc_httpd` 处理读取、动作、配置互斥及静态文件。 | 以实际内容校验 JSON 快照。未变化时复用解析结果。首页同时比较资源引用、加载方式与内容。 |
| 采集与归属 | `hnc_dpid` 按流量特征采集和统计，设备页合并当前设备、周期与历史状态。 | 区分采集中断、无流量和设备离线。重连或换址时核对设备代次及计数起点。 |
| 规则执行 | 控制面经规则脚本、TC 工具和可用的 eBPF 组件下发。下行使用设备队列，上行根据内核能力使用 IFB 或降级方案。 | 对比期望、内核规则和流量增量，分别核对方向和协议族。实际硬件卸载要在手机复测。 |
| 通知与恢复 | 站内事件写入后，`src/dpid/notify` 根据 `data/notifications.json` 处理分类、静默和投递。`hnc_httpd` 提供设置、最近结果与试发。 | 缺省配置使用默认值。设置写入携带读取版本，冲突时重读。系统回执和用户能否看到横幅分开记录。 |
| Android 辅助 | `hnc_applabel.dex` 等桥接 Android 服务，能力因 ROM 和管理器而异。 | 遇到缺失能力时保留提示，不将降级结果当作真机通过。 |
| 发布 | 模块版本、WebUI、规则元数据、安装包和更新清单使用同一版本。稳定读取 `main/update.json`，Dev 读取 `dev/update-dev.json`。 | 先核对同标签下载链接和摘要，再切稳定入口。armv7 手动更新。 |

### 全局与设备限速如何叠加

全局整形由 `RootShaperArbiter` 合并手动上限、自动调速和温控目标。热点下行及可用的 IFB 上行各有一棵 HTB 树。根类 `1:1` 的速率和上限相等。HTB 的子类可以直接消费保底带宽，因此核对根类之后还要核对子类。

- 开启共享时，普通设备和默认类保留各自的 `ceil`。每个等额类改为 512 bit/s 保底，另设 1600 字节的小突发桶，按需借用父类额度。99 台设备加默认类的保底合计 51.2 kbit/s。此数值只在队列内部使用。
- 默认类和普通设备按相同优先级参与调度。设备自己的突发上限、过滤器和叶队列保留。关闭总限速时归还普通类的带宽。在已有全局限制下加入的设备按相同策略下发。
- 原生路径在 TC 锁内确认根归属、设备代次和过滤器，修改前准备双向计划，写入后再独立读回。特殊分配不按普通类改写。核验遇到超额保底或无法读取时，不能仅凭根速率报告已核实。
- `1 Gbit/s` 是本系列的默认根速率。需要实测高带宽的用户应同时记录实际基线、固件卸载状态、两端接收统计和队列增量。该约定不能作为千兆设备实测速率的证明。

独立双端实验见 [test/sim/aggregate621](test/sim/aggregate621/README.md)。在独立测试机中用真实双栈客户端、路由器和服务端复算接收量。

## 一、全栈架构总览（6 大核心原生组件 + 辅助工具）

HNC 使用 Go 1.27 实现控制与分析，C 和 eBPF 负责部分内核交互及进程管理。源码面向 `arm64-v8a` 和 `armeabi-v7a`。能力由当前内核、ROM、管理器、接口和实际回读决定，设备型号只用于安排复测。

### 1.1 系统组件与数据流拓扑图

```text
+-----------------------------------------------------------------------------------+
| 客户端浏览器 / KernelSU WebUI / SukiSU / APatch / Magisk 本地免密与远程配对终端    |
+-----------------------------------------------------------------------------------+
                                        |  HTTP / HTTPS (:8443 / :8444) + SSE
                                        v
+-----------------------------------------------------------------------------------+
| 1. hnc_httpd (daemon/hnc_httpd -> daemon/hnc_httpd/hnc_httpd, Go 1.27)            |
|  - CoreHub 四舱壁防连坐隔离: dataplane / dpi_shm / android_bridge / storage        |
|  - WorldSnapshot 无锁原子快照环 (GET /api/vector_sync < 50ns 零锁读取)            |
|  - 战术舱: VectorExpress / UpdateLeash / ThermoCruise(双温源) / FlowScalpel       |
|  - 本机守护中心: 8s 租约 BPF 流量 / 单飞 batterystats 耗电 / L1 审计 / 四档防火墙 |
|  - RootShaperArbiter 根带宽统一仲裁 (1:1 总顶 + 5Mbps/2Mbps 保底地板 + 压速归因)  |
|  - DataplaneActor 常驻长连接 RTNetlink + 双栈 iptables/ip6tables --noflush 提交   |
|  - 单锁 DNS 解析接管 (弱网 serve-stale + Captive Portal 门户探测逃生放行)         |
|  - 双卡物理槽位引擎 (原生 dumpsys isub + telephony.registry + BOOTCLASSPATH 保护) |
+-----------------------------------------------------------------------------------+
       ^                      ^                         ^                     |
       | 16KB 无锁 mmap       | 只读加载                 | 本地控制 / 协同      | 原生 Netlink /
       | run/shm_vector.bin   | data/devices.json       | run/hotspotd.sock   | 原子管道下发
       | (v3 双域流正交拆分)  | (唯一写盘契约)           | + clsact 状态对账    v
+------------------+  +----------------------+  +--------------------+  +-----------+
| 2. hnc_dpid      |  | 3. hnc_watchdog      |  | 5. hotspotd        |  | 6. clsact |
| (src/dpid/cmd/   |  | (src/dpid/cmd/       |  | (daemon/hotspotd,  |  | hnc_clsact|
|  dpid, Go 1.27)  |  |  hnc_watchdog, Go)   |  |  含 hnc_ipc 与     |  | _ctl +    |
|                  |  |                      |  |  mdns_resolve, C11)|  | hnc_tc_   |
| - epoll AF_PACKET|  | - pidfd / pidfile    |  |                    |  | ingress + |
| - SNI/JA4/QUIC   |  |   守护巡检与自愈      |  | - 热点链路事件监听 |  | hnc_clsact|
| - 智能防抖前台轨  |  | - 四档省电停表状态机 |  | - 高通 BPF tether  |  | .bpf.c    |
| - LeakGuard+L2审 |  | - m4_owner.go 唯一   |  |   limit/downstream |  |           |
| - 双域 conntrack |  |   原子写 devices.json|  |   map 硬件卸载控制 |  | - 双栈着色|
| - eBPF 字节采样  |  +----------------------+  +--------------------+  | - PERCPU  |
+------------------+             |                                      |   槽位计数|
       ^                         | 监控与降级直盯                       +-----------+
       | Bionic fork()+execv()   v                                            |
+--------------------------------------------+                                |
| 4. hnc_launcher (src/launcher, 含          |                                |
|    fork_probe, C11 原生守护启动器)          |                                |
| - 绕过 ColorOS 16 / SukiSU CLONE_VFORK     |                                |
|   EPERM 拦截, 指数退避守护 hnc_dpid        |                                |
+--------------------------------------------+                                |
       |                                                                      |
       +----------------------------------+-----------------------------------+
                                          v
+-----------------------------------------------------------------------------------+
| Linux 5.10 ~ 6.6+ 内核双域数据面 (热点口 wlan2/ap0/ap_br_*/swlan0 + ifb0 + 本机)  |
| - skb->mark 正交高位位段 (低 16 位 0x0000ffff 完整保留给 Android netd)            |
| - Tier-A 预留 EDT 调度     | Tier-B 原生 Netlink     | Tier-C 脚本或批处理回退     |
| - 热点转发子链 (FORWARD/mangle: HNC_SCALPEL / HNC_CONNBLK / HNC_V6_EXPRESS / LEASH)|
| - 本机守护子链 (OUTPUT: HNC_SELF_UID / HNC_SELF_DNS / HNC_SCALPEL_HOST + SOCK_DESTROY)|
+-----------------------------------------------------------------------------------+
```

### 1.2 六大核心原生组件与辅助工具清单

| 序号 | 组件名称 | 源码目录 | 运行时产物路径 | 语言与依赖 | 核心职责边界 |
|---|---|---|---|---|---|
| 1 | `hnc_httpd` | `daemon/hnc_httpd` | `daemon/hnc_httpd/hnc_httpd` | Go 1.27 | 控制面 HTTP/WebUI 网关、`CoreHub` 四舱壁、`RootShaperArbiter`、主动战术舱、本机守护中心（流量/耗电/隐私审计/四档防火墙/本机手术刀）、长连接 RTNetlink 数据面下发、DNS 接管与双卡引擎 |
| 2 | `hnc_dpid` | `src/dpid/cmd/dpid` | `bin/hnc_dpid` | Go 1.27 | 不解密深度包检测（SNI/JA4/QUIC/ECA-SPLT）、威布尔半马尔可夫前台识别、`LeakGuard` 与 L2 `self_capture` 明文深度审计（含 `CREDENTIAL` 与 ISO 7064 `ID_CARD`）、双域流拆分与 `shm_vector.bin` v3 写端 |
| 3 | `hnc_watchdog` | `src/dpid/cmd/hnc_watchdog` | `bin/hnc_watchdog` | Go 1.27 | 进程健康巡检（`pidfd` + pidfile）、省电状态机、网卡迁移规则恢复、`m4_owner.go` 唯一合法写盘 `data/devices.json` |
| 4 | `hnc_launcher` | `src/launcher` | `bin/hnc_launcher`、`bin/fork_probe` | C11 (Bionic) | 以无 `CLONE_VM` 的标准 `fork()+execv()` 绕过 ColorOS 16 / SukiSU `CLONE_VFORK EPERM` 限制，专职拉起并守护 `hnc_dpid` |
| 5 | `hotspotd` | `daemon/hotspotd` | `bin/hotspotd`、`bin/hnc_ipc`、`bin/mdns_resolve` | C11 + `libbpf v1.4.7` | 热点链路事件监听、`run/hotspotd.sock` 本地 IPC 通道、高通 BPF 卸载表项驱逐与硬件加速探测压制 |
| 6 | `hnc_clsact_ctl` | `daemon/clsact_ctl`、`daemon/tc_netlink`、`src/dpid/bpf` | `bin/hnc_clsact_ctl`、`bin/hnc_tc_ingress`、`bin/hnc_clsact.o` | C11 + eBPF | 裸系统调用 TC `clsact` eBPF 加载挂载、双栈 L2/L3 着色、`dev_stats_map` 统计、入站预提权、`hnc_tc_ingress` 挂载与内核策略对账 |
| 辅助 | `hnc_applabel.dex` 等 | `tools/applabel`、`bin/` | `bin/hnc_applabel.dex`、`./bin/self_firewall_sync.sh`、`./bin/hnc_json`、`./bin/hnc_env.sh` | Java DEX / POSIX sh | 按需提取本机应用本地化标签、本机双栈四档防火墙同步与六道防自锁校验、内核 `flock` 原子 JSON 配置读写与运行环境收敛 |

### 1.3 各原生组件关键实现细节

1. **`hnc_httpd`（控制面与双域网关中枢）**：
   - 启动时对 `run/httpd.lock` 加非阻塞 `flock` 排他锁，杜绝双实例抢占 `:8443` / `:8444` 端口。
   - 采用 Go 1.27 标准库高吞吐 JSON 引擎，聚合热点态势、设备列表（内存合并 `data/devices.json`、`data/rules.json`、`data/device_names.json` 与实时速率）、DPI 分析、射频信号诊断（`RSRP`/`SINR` 与四维空口归因）、五大主动护航战术舱以及「本机守护」中心全套接口（`/api/local_apps/traffic`、`/api/local_apps/power`、`/api/local_apps/privacy_audit`、本机防火墙与本机连接手术刀）。
   - 执行外部 Android 命令时严守环境变量铁律：优先直读 `/proc`、`/sys`、`/sys/fs/bpf/netd_shared` 或调用原生 C++ Binder 服务（`dumpsys isub`、`dumpsys telephony.registry`、`dumpsys tethering`、`dumpsys netstats`、`dumpsys batterystats`）；确需调用 `content`、`settings`、`cmd`、`am` 等依赖 `app_process` 的包装命令时，完整保留宿主 `BOOTCLASSPATH`、`SYSTEMSERVERCLASSPATH` 与 `ANDROID_*` 环境变量，严禁以空环境拉起导致静默失败。
2. **`hnc_dpid`（深度包检测与共享内存 v3 写端）**：
   - 基于 `AF_PACKET` 与纯 `epoll` 事件驱动捕获双栈流量，无需安装中间人根证书即可提取 DNS CNAME 链、TLS ClientHello SNI 与 JA4 指纹、抗后量子分片 QUIC Initial 与 QTP 传输参数、前 8 包方向与包长序列（SPLT），以及 120ms 门控时间因果突发传播。
   - 默认启用威布尔半马尔可夫「智能防抖」前台意图识别模型，支持长视频分段缓冲保持、语音/音乐伴随轨解耦与锁屏防后台推送篡位。
   - 内置 `LeakGuard` 与按需 L2 `self_capture` HTTP/DNS 明文深度载荷审计引擎，非阻塞检测未加密请求中的手机号、IMEI/OAID、精确经纬度、MAC（硬过滤 Android 占位假 MAC `02:00:00:00:00:00`）、高危鉴权凭据（`CREDENTIAL`，设短业务 `sid` 长度与熵值门槛防误报）及通过 ISO 7064 (MOD 11-2) 强校验的二代身份证号（`ID_CARD`）；自动旁路 `tun+`（如 `FlClash`）代理虚拟接口二次重抓消除三重重复告警。
   - 在连接追踪与共享内存发布层将热点下游转发流（`hotspot_flows`）与宿主本机流（`host_flows`）正交隔离，连接级速率严格统一字节/比特量纲换算（杜绝 `B/s` 与 `bps` 8 倍错位），并对进入 `TIME_WAIT` 态的本机连接保持原套接字 UID 归属而不误归入 `UID 0`；接口未就绪时通过可恢复错误判定自动退避重试，避免永久滞留盲模式。
3. **`hnc_watchdog`（生命周期巡检与单一设备写盘者）**：
   - 通过 Linux `pidfd` 与 `run/*.pid` 心跳时间戳巡检各守护进程存活状态；监听热点启停与上下行接口切换，驱动数据面规则重放与自愈。
   - 内嵌 `m4_owner.go`（调用 `src/dpid/devscan` 与 `src/dpid/devname`）订阅 `RTNLGRP_NEIGH` 内核邻居事件（配 `500ms` 读取超时、`512KiB` 缓冲、`ENOBUFS` `1 Hz` 限流全量重同步与 `1s..30s` 指数退避重连），作为全系统唯一合法写盘者原子更新 `/data/local/hnc/data/devices.json`。
4. **`hnc_launcher` + `fork_probe`（C 原生启动器）**：
   - 现有基准环境观察到 Go 的进程创建调用可能返回 `EPERM`。`./service.sh` 用 `hnc_launcher` 守护 `hnc_dpid`。C 启动器在 `run/dpid_guard.pid` 持有单实例锁，并登记 `run/dpid.child.pid`。只有取得 `run/dpid.lock` 的 dpid 实例发布 `run/dpid.pid`。停止时核验进程身份，等待子进程退出并回收。单独看到 PID 文件不足以证明服务存活。
5. **`hotspotd` + `hnc_ipc` + `mdns_resolve`（硬件卸载控制与辅助解析）**：
   - 监听热点链路状态变化，维护 `0600` 权限的 `run/hotspotd.sock` 本地控制套接字（供 `./bin/device_detect.sh` 或 `hnc_ipc` 查询状态、触发刷新与卸载切换），并在受控设备生效瞬间协同压制高通 BPF `tether_limit_map` 与 `tether_downstream4/6_map` 硬件快路径。
   - 上游探测最后才使用 `/proc/net/route`。与其他探测路径一样，先排除已知下游、VPN 和隧道接口（含 `ppp*`）。只在目的地与掩码均为零、处于 UP 状态的默认路由中选择最低 metric 对应的上游。多个候选接口并列最低时返回不确定。
   - `mdns_resolve` 提供轻量级局域网多播主机名辅助解析。
6. **`hnc_clsact_ctl` + `hnc_tc_ingress` + `hnc_clsact.bpf.c`（内核 eBPF 与入站控制）**：
   - `hnc_clsact.bpf.c` 针对 Linux 5.10 ~ 6.6 Verifier 及 32 位 ARMv7 `NET_IP_ALIGN=2` 严格对齐硬化：支持双层 VLAN（802.1Q/QinQ）剥离、4 层有界 IPv6 扩展头遍历并豁免 ICMPv6 NDP/RA/MLDv2 报文、按 `mac_mark_map` / `ip_mark_map` 执行双栈双向着色、写入 `PERCPU` `dev_stats_map` 槽位字节计数、在进入 `ifb0` 前为实时游戏/语音小包预提权，并统一返回 `TC_ACT_UNSPEC (-1)` 使后续 `prio 2` 过滤器继续串联执行。

## 二、进程间契约与存储分层

### 2.1 `CoreHub` 四舱壁防连坐隔离中枢

`daemon/hnc_httpd/core_hub_v6.go` 将控制面内部任务严格隔离在四个独立舱壁（Bulkhead）内，任一慢操作或外部异常绝不波及 WebUI 读取与其他子系统：

| 舱壁标识 | 内部组件 | 职责范围 | 超时与熔断护栏 |
|---|---|---|---|
| `dataplane` | `DataplaneBulkhead` | RTNetlink 队列调速、双栈防火墙规则批量提交、流控对账 | 单写者串行有界队列 + 单向固定锁序（严禁反向加锁死锁） + `recover()` 异常隔离 + 单调时钟心跳 |
| `dpi_shm` | `DpiShmBulkhead` | 无锁读取 `run/shm_vector.bin` 共享内存与 `run/dpi_state.json` 回退缓存 | 页大小与头部强校验 + `SIGBUS` 保护 + 超期零报错回退 JSON |
| `android_bridge` | `AndroidBridgeBulkhead` | 调用 `dumpsys`、`cmd` 等系统桥接查询 | `ExecIsolatedAndroidCmd` 强制 `Setpgid: true` 2s 硬超时向 `-pgid` 发送 `SIGKILL` 连根清理孙进程；连续 2 次超时触发 45s 半开熔断 |
| `storage` | `StorageBulkhead` | 持久化配置读写、统计归档、备份导出与配置医生自检 | 互斥锁 + 同目录 `.tmp` `fsync + rename` 原子写 + 失败即删 `.tmp` + `/api/json_health` 完整缓冲输出防截断 |

前端主轮询端点 `GET /api/vector_sync` 直接通过 `atomic.Pointer[WorldSnapshot]` 无锁读取后台协程预编码的最新快照（耗时 `<50ns`），请求路径零互斥锁等待、零磁盘 I/O、零子进程派生。

### 2.2 `m4_owner.go` 单一写盘契约与内存合并层

- **唯一写盘者**：`/data/local/hnc/data/devices.json` 在运行期仅允许由 `hnc_watchdog` 内的 `m4_owner.go` 写入（扁平小写 MAC 到包含 `ip`、`mac`、`hostname`、`hostname_src`、`iface`、`rx_bytes`、`tx_bytes`、`status`、`last_seen` 9 个固定字段的对象映射）。主动刷新通过写入 `run/devices.refresh` 随机凭据并等待 `run/devices.refresh.ack` 回执完成握手。
- **只读应急合并**：`hnc_httpd` 绝不回写 `data/devices.json`。当 `ACTIVE` 态下文件超期或刷新回执超时时，`hnc_httpd` 以 2 秒冷却周期从内核 Netlink 邻居表只读提取在线条目，在内存深拷贝中叠加 `data/rules.json`、`data/device_names.json` 与实时速率后返回前端。

### 2.3 `run/shm_vector.bin` 16KB 双槽无锁共享内存契约（`SchemaVersion = 3`）

`src/dpid/shm` 与 `daemon/hnc_httpd` 通过 `/data/local/hnc/run/shm_vector.bin` 交换快照。写端检查路径与映射身份，读端核对帧格式、序列与新鲜度。失效后重新打开，缺少有效来源时报告不可用。

1. **固定 16384B 页对齐双槽布局**：总大小严格锁定 `16384` 字节（匹配 Android 15/16 `16KB` 内存页），划分为 `[0..64)` 顶层控制头、`[64..8224)` Latch Slot 0 与 `[8224..16384)` Latch Slot 1，采用 `seqcount_latch` 奇偶序列号双缓冲机制。
2. **头部强校验与双域流正交拆分（`SchemaVersion = 3`）**：顶层控制头包含固定魔数 `Magic=HNCVSHM1`、结构版本号 `SchemaVersion=3`、精确载荷尺寸 `PayloadSize`、`CLOCK_BOOTTIME` 跨休眠单调时钟戳以及序列号前后屏障（含 RMW 读屏障校验），彻底拦截半写帧与脏读。每个双槽 `64B` 槽头末尾偏移 `slot[60:64]` 新增 `uint32` `HostFlows` 字段，将热点下游终端转发流（`hotspot_flows`）与宿主手机本机流（`host_flows`）在物理采集与共享内存层彻底正交拆分，消除手机自身后台连接混入热点活跃连接数导致的虚高。
3. **32 位 ARMv7** 共享帧内的 64 位字段按 8 字节对齐。发布与读取使用原子操作和固定偏移，跨编译的测试包检查类型和布局。实际原子访问与 16 KiB 页兼容性仍须在对应设备上验证。
4. **兼容读取** 新旧进程间头部、载荷尺寸或时间窗不一致时，不解释旧帧。支持 JSON 回退的接口核对 `run/dpi_state.json` 的可用性与时间戳。不能用过期速率充当实时数据。

### 2.4 HTTP 后台恢复与静态资源

`hnc_httpd` 对实际运行的后台协程分别处理 panic。异常退出后按退避间隔重试，正常返回结束该循环。`/api/health` 提供循环 panic 次数和 HTTP 进程内拒绝的大文件写入计数。

静态 HTTP 响应按客户端的 `Accept-Encoding` 提供 gzip，ETag 对应实际响应字节。入口页重校验并引用带内容哈希的资源。默认 HTTP 首屏延后加载护航脚本，液态玻璃的折射引擎按主题加载。打包时逐文件压缩 JavaScript，磁盘入口继续按相同顺序运行经典脚本，供管理器 WebView 和离线预览使用。

### 2.5 `32MB tmpfs` 瞬态盘与持久化 `data/` 物理分离

1. **瞬态内存盘 `/data/local/hnc/run/`（`32MB tmpfs`）**：
   - 开机挂载为上限 `32MB` 的内存文件系统，保护手机 UFS 闪存免受高频状态刷写磨损。主要 Go 写入进程共用 `runfs.lock`，从较大文件的余量检查到原子替换持有同一把锁，给 PID、锁和小型状态文件保留空间。
   - 运行目录只保存受限临时文件。`online_hours.jsonl` 在 512 KiB 触发裁剪，保留较新的完整行。常用状态文件还包括 `shm_vector.bin`（16KB）、`dpi_state.json`、各守护进程 `*.pid`（`httpd.pid`、`dpid.pid`、`watchdog.pid`、`launcher.pid`、`hotspotd.pid`、`dpid_guard.pid`）、`hotspotd.sock`、`local_admin.secret`（`0600`）、`iface_detect.json`、`capabilities.json`、`root_env.json` 及运行期锁文件。
2. **持久化目录 `/data/local/hnc/data/`（硬配额轮转）**：
   - 核心配置：`rules.json`、`device_names.json`、`known_devices.json`、`remote_tokens.json`、`leakguard_config.json`、`vector_express.json`、`update_leash.json`、`thermo_cruise.json`、`rmac_policy.json`、`encdns.json`、`self_policy.json`、`self_firewall.json` 等。
   - 设备原始计数与归档分别在 `data/stats_raw.jsonl` 和 `data/stats_daily.jsonl`。应用和整机用量按本地日期存为 `data/app_usage.YYYYMMDD.json`、`data/phone_usage.YYYYMMDD.json`。识别历史在 `data/dpi_history/stats.YYYYMMDD.jsonl`。
   - 本机真值自训练子目录 `data/self_studio/`：存放本机自训练工作台流水与蒸馏中间集（`self_attrib.*.jsonl`、`label_samples.*.jsonl`、`self_fg.*.jsonl`、`apk_domains.json` 等），实施单文件截断与目录总容量硬配额轮转。
   - **零孤儿临时文件铁律**：所有原子写操作统一采用同目录临时文件写入 + `fsync` + `close` + `rename`；任一环节失败（特别是磁盘满 `ENOSPC`）立即调用 `os.Remove` 清理临时文件，严禁遗留 `0` 字节 `.tmp.*` 孤儿文件。

## 三、内核数据面完整架构

### 3.1 正交高位 `skb->mark` 位段契约

标记分配以 `./bin/hnc_constants.sh` 和对应 Go、C 常量为准。旧文档将设备与应用字段写反，并把最高位单列为豁免位，按旧表写入会覆盖应用槽位。

| 掩码 | 位段 | 用途 |
| --- | --- | --- |
| `0x0000ffff` | [15:0] | Android `netd` 的路由与权限。HNC 写标记时保留。 |
| `0x00ff0000` | [23:16] | 设备标志 `0x00800000` 和槽位 1 至 99。 |
| `0x03000000` | [25:24] | 设备内应用优先级。高、普通、低分别使用 1、0、3。 |
| `0xfc000000` | [31:26] | 应用限速槽位 1 至 63。 |
| `0xffff0000` | [31:16] | `CONNMARK` 保存与恢复的掩码。 |

`HNC_PREROUTE_GUARD` 处理路由前的旧标记。`HNC_RESTORE` 在 `mangle/FORWARD` 恢复高位。应用下行标记在 `POSTROUTING` 的 `HNC_SAVE` 之前，`HNC_EGRESS_FIX` 排除已知上游及隧道。Express 和 UpdateLeash 的双向选择只放在 `FORWARD`。旧 `POSTROUTING` 跳转仅在完全匹配时删除，防止在不支持 `xt_mac` 的入口挂接。

### 3.2 探测、选择、降级和复核

`ProbeDataplaneTier` 提供能力快照。执行器单独记录操作结果，页面分别显示支持程度、已写入的目标和观测结果。芯片的热点硬件卸载与 `clsact` 软件分类是两个独立条件。

| 层级 | 必要证据 | 边界 |
| --- | --- | --- |
| `tier1_ebpf_edt` | 卸载已受控、分类器读回、可用 `fq` 和已绑定的 EDT 时间戳调度器 | 预留。内置分类器负责标记和统计，仅凭挂载或检测到 `fq` 不会晋级。 |
| `tier2_native_netlink` | 当前接口可以使用路由 Netlink | 根与设备 HTB、叶子、过滤器和上行路径仍须分别检查。 |
| `tier3_atomic_batch` | 原生路径不可用且相应工具可执行 | 保留旧接口名。`tc` 批处理可能部分执行。Express 恢复使用 `tc -batch -` 以便首错停止，其他路径按各自的读回与补偿逻辑处理。 |

- 探测带接口名、索引、请求序号和过期时间。换口、取消或结果过期时丢弃旧结果。活动中没有原生能力时可在 15 秒后再探，卸载样本有效窗最多 90 秒。空闲时减少探测，真实可用性需在执行时重新核实。
- 下行对应热点口发往客户端的流量，上行对应从客户端进入热点的流量。有 IFB 时可重定向整形。只有 ingress policing 时按能力返回限速结果，不能据此判定支持排队、延迟或抖动。缺少上行路径要保留下行结果和待补挂目标，清除时还要检查已有上行资源。
- 参数以 kbit/s 下发，存储和界面的 Mbit/s 按 1000 换算。设备下行校准仅作用于启用根 HTB 的正速率。兼容模式 100%，精准模式未自定义时 85%，自定义范围 50% 至 120%。上行和清零不乘校准系数。
- `netem` 与应用队列争用同一设备叶子时返回冲突，不能删除仍在使用的子树。锁繁忙、能力缺失和部分应用分别回报。失败时保留所属资源的重放记录，再次执行前核对状态与代次。

### 3.3 `RootShaperArbiter` 统一根带宽仲裁与 HTB 队列树

为防止多个自动化模块叠加压速导致热点“假断网”，控制面设立统一的 **`RootShaperArbiter`** 仲裁器管理下行热点口与上行 `ifb0` 的根类 `1:1` 带宽上限：

- **多源互斥与取严仲裁**：统一汇集用户手动全局整形、`5G Autorate` 空口缓冲膨胀自适应控制、`ThermoCruise` 电芯与壳温巡航以及 `VectorExpress` 背景池收束请求，消除多模块各自直改 `1:1` 造成的振荡与覆盖。
- **全局保底带宽地板（Floor）与显式归因**：任何自动压速路径均受硬性最低保底地板保护——**下行不低于 `5Mbps`，上行不低于 `2Mbps`**，并带施密特回差平滑恢复；一旦自动压速生效，`/api/vector_sync` 与诊断面板同步输出明确的触发模块与原因码（如温控降速或基站拥塞收口）。
- **核心 HTB 类别拓扑**：
   - `1:1`：全局根父类（由 `RootShaperArbiter` 统一仲裁总顶 `ceil`）；
   - `1:8010`（双栈过滤器 `prio 4` / `prio 5`）：**`VectorExpress` 低时延专道**（`prio 0`，浅驻留 `fq_codel target 2ms / interval 40ms`，避开 `prio 1` eBPF 着色、`prio 2` `mirred`/`police` 及第 16 号设备类 `1:10`）；
   - `1:<cid>`（`cid` 对应受控设备槽位）：每台受控终端独立 HTB 类，内部可进一步挂载 `1:9001+` 单应用限速子类与 `1:a0XX` 动态三档应用 QoS 队列；
   - `1:fffe`：`2.5Gbps` 局域网互传免限速直通类；
   - `1:9999`（含 `1:9990` 收束子通道）：**默认未分类流量与突发收束队列**（承载普通未限速流量及 `UpdateLeash` 超过 `200MB` 免死缓冲后的后台大包更新平滑收束流）。

### 3.4 双栈规则的更新、核验与撤销

每个地址族分别检查工具与实际链状态。能批量下发时使用 `--noflush`，兼容路径按命令能力处理。只有两族和预期规则均核实后才能报告完整成功。缺少某一族、读取出错或外部规则冲突时保留原因与恢复状态。跨地址族、队列和文件之间没有统一的内核事务。

| 核心子链名称 | 挂载表与父链 | 功能契约与防误伤守卫 |
|---|---|---|
| `HNC_SCALPEL` | `filter / FORWARD` | 热点转发域 `FlowScalpel` 连接手术台链：下发精确五元组瞬时 `REJECT`（配合原生 `IPCTNL_MSG_CT_DELETE` 秒斩死流）或带 TTL 的精确冻结规则，内置本机网关、DNS 端口（53/853）与管理端口硬豁免防自锁 |
| `HNC_CONNBLK` / `HNC_CONNBLK_DNS` | `filter / FORWARD, INPUT` | 应用连接阻断与 `LeakGuard` 隐私封禁链：严守公共 CDN / 共享云底座防连坐边界，优先精确阻断目标域名/SNI，绝不因单一埋点共享 IP 误封主流正常应用 |
| `HNC_V6_EXPRESS` | `mangle / FORWARD` | Express 的双向分类，和设备标记、应用优先级分别核验。 |
| `HNC_V6_LEASH` | `mangle / FORWARD` | 按已保存的更新策略标记受限流量，清理时核对旧入口。 |
| `HNC_QUIC` / `HNC_QUIC_APPLIM` | `filter / FORWARD` | 排障兜底「强制 QUIC 回落 TCP」与受控单应用双栈 `UDP 443` 防逃逸阻断链，热点停用时幂等摘除不留残余 |
| `HNC_TUN_GUARD` / `HNC_ISOLATE` | `filter, mangle / FORWARD` | 自动感知本机 `tun+` / `wg+` 代理隧道智能礼让防环路、双栈 `TCPMSS --clamp-mss-to-pmtu` 钳制及客户端二层/三层互访隔离 |
| `HNC_SELF_UID` | `filter / OUTPUT` | 本机守护域 UID 四档安全防火墙链（放行 / 仅禁明文 HTTP / 禁移动数据 / 全局禁网），协同封禁 Android 13+ SDK Sandbox `uid+10000` 并经 `./bin/self_firewall_sync.sh` 六道防自锁门禁守卫 |
| `HNC_SELF_DNS` | `filter / OUTPUT` | 本机直连明文 DNS 封堵链：拦截受控本机应用绕过系统加密 DNS 直连外网 `:53` 端口的 UDP/TCP 明文解析请求并执行 `DROP` |
| `HNC_SCALPEL_HOST` | `filter / OUTPUT` | 本机连接手术刀专用链：配合内核 `SOCK_DESTROY` 即刻销毁本机目标 Socket，并对目标五元组下发精确秒断或带 TTL 的临时冻结规则 |

清理或关闭热点时，`./bin/cleanup.sh` 及其辅助脚本校验父链、匹配条件、接口代次、`run/tc_root_owned_*` 等证据。遇到无法证明归属的资源停止对应操作并保留恢复信息。复核需覆盖其他模块的规则和已更换设备的同名接口。`restart` 仅在完整清理和双栈规则读回都成功后启动服务；失败返回非零，保留恢复信息供再次清理，不能让启动与未完成清理并行；卸载归还失败且持有 IPC 凭据时保留热点服务端，供再次清理。升级观察期间，主动重启先短暂取得回滚锁写入清理进程标记，再停进程；观察者见到存活标记时不计崩溃。停机后短暂持锁清空 PID 基线和标记；若清理进程异常退出，观察者核对进程启动时刻并恢复空基线。首次取锁忙时在停进程前拒绝重启；停机后的短暂锁竞争在锁外限时重试，已有 PID 基线只清空而不创建新文件，持锁区不执行停机或网络命令。

看门狗先核验根队列和防火墙，再通过 Netlink 检查在线设备的下行 HTB 类。单个设备类丢失时，与 WebUI 的手动修复共用 `tc_manager.sh restore <iface>`，保留根队列。根队列或防火墙丢失仍走完整恢复。数据面诊断区分用户设置、内核 HTB 上限与实际采样速率，读取失败时报告不可用。HTTP 服务的 `internal/tcstats` 负责解析 Shell 回退的统计输出。

## 四、本机守护双域架构（Host & Hotspot Dual-Domain Guardian）

在守护下游热点终端的同时，HNC 构建正交独立的**手机本机守护中心**，覆盖本机应用实时流量、后台耗电归因、双层明文隐私审计与本机出站防火墙：

1. **按需 8s 短租约本机实时网速与前后台流量引擎（`GET /api/local_apps/traffic`）**：
   - 只读访问 Android `netd` 内核共享 BPF 映射 `/sys/fs/bpf/netd_shared/map_netd_app_uid_stats_map`（兼容回退 `stats_map_A` / `stats_map_B`）与 `map_netd_uid_counterset_map`（区分 `SET_DEFAULT` 后台与 `SET_FOREGROUND` 前台），结合 `dumpsys netstats --uid` 周期校准历史前后台蜂窝与 Wi-Fi 累计流量。
   - 高频速率差分循环严格采用前端视图驱动的 **8 秒短租约（Lease）按需激活机制**：仅当用户停留在「本机守护」相关面板时续租采样，退出页面逾 8 秒即自动停表休眠，日常后台零轮询开销。
2. **流式单飞缓存后台耗电与射频唤醒归因引擎（`GET /api/local_apps/power`）**：
   - 经 `AndroidBridgeBulkhead` 流式逐行解析 `dumpsys batterystats --charged`（避免将数十 MB 原始输出整体读入内存造成 GC 尖峰），内置 `singleflight` 并发请求合并与缓存窗口。
   - 精准提取各 UID 充电后累计耗电（Android 14+ 支持拆分后台/息屏独立 `mAh`）、Partial Wakelock 持锁时长、Alarm 定时唤醒次数以及蜂窝基带射频唤醒（Cellular Radio Wakeup）归因排行。
3. **L1 零抓包实时套接字审计 + L2 深度载荷隐私安检（`GET /api/local_apps/privacy_audit` & `self_capture`）**：
   - **L1 零抓包实时套接字审计**：无需开启网卡混杂抓包，直接关联本机活跃 Socket UID（含 `TIME_WAIT` 历史归属保持，杜绝套接字释放瞬间错归 `UID 0`）、目标端口（如 `:80`/`:8080` 明文端口、外网 `:53` 直连明文 DNS）与内置广告/追踪 SDK 域名指纹库，零额外功耗揭示本机应用后台明文联网与追踪连接态势。
   - **L2 按需 `self_capture` HTTP/DNS 深度载荷审计**：用户主动开启本机深度审计时，自动跳过 `tun+` 代理虚拟网卡回流重抓（消除 `FlClash` 等代理软件下的三重重复告警），非阻塞扫描未加密 HTTP 请求头/体与明文 DNS 报文，在手机号、IMEI/OAID、精确经纬度与真实 MAC（过滤 `02:00:00:00:00:00` 隐私占位地址）基础上，检测高熵登录鉴权凭据（`CREDENTIAL`，剔除短业务 `sid` 误报）与经 **ISO 7064 (MOD 11-2) 校验位强核验**的 18 位身份证号（`ID_CARD`）。
4. **本机安全防火墙四档管控、`uid+10000` 沙盒协同与本机手术刀**：
   - `filter/OUTPUT` `HNC_SELF_UID` 提供单应用四档管控：**放行**、**仅禁明文 HTTP**（精确拦截非加密 HTTP 端口，倒逼回落 HTTPS 而不影响正常加密业务）、**禁移动数据**（蜂窝上游 `rmnet+`/`ccmni+` 等阻断、Wi-Fi 放行）与**全局禁网**。
   - **Android 13+ SDK Sandbox 协同封禁**：对常规宿主应用 UID（`appId` 位于 `10000..19999`），自动推导并同步封禁其伴生沙盒进程 UID（`uid + 10000`），封堵内嵌广告 SDK 借独立沙盒 UID 绕过宿主网络限制的通道。
   - **六道防自锁门禁**：硬豁免系统核心特权 `appId`（`uid % 100000 < 10000`，全面覆盖主用户与多用户/应用分身）、HNC 与当前 Root 管理器宿主包、仅限回环与本机局域网目标地址的 WebUI 管理会话端口（`:8443`/`:8444`，封堵外网同号端口绕过禁网）、回环接口 `lo`、局域网/热点网关控制报文及系统连通性基础链路，配合 `HNC_SELF_DNS`（`:53` `DROP`）与 `HNC_SCALPEL_HOST`（`INET_DIAG` `SOCK_DESTROY` 瞬断存量连接 + 五元组秒断/冻结）形成完整闭环。

## 五、控制面关键可靠性契约

1. **双卡物理卡槽真值、5G SA/NSA 权威判定与防「第 3 张幽灵卡 / 过期假干扰」铁律**：
   - Android `telephony.db/siminfo` 的自增主键 `_id`（`subId`）随历史换卡不断增大，严禁将其直接当作卡槽号。
   - `daemon/hnc_httpd/sim.go`、`phone_usage_sim.go` 与 `signal_monitor.go` 统一走原生 `dumpsys isub` + `dumpsys telephony.registry` 权威链路，严格过滤 `INVALID_SUBSCRIPTION_ID`（`2147483647`）、`pid>=2` 软 SIM 槽及 `v4-` CLAT 接口前缀，按 `activeDataSubId` -> `defaultDataSubId` -> 在位物理卡槽 `simSlotIndex`（`0` 为卡 1，`1` 为卡 2）精确映射，锁定当前数据卡真实 5G SA / NSA 注册态（防止副卡字段将 5G SA 误导为 NSA），并对射频信号样本执行严格新鲜度窗口校验（自动淘汰隔天超期样本，杜绝旧样本触发假强干扰告警）。
   - 双卡硬件（`modemCount <= 2`）严格最多渲染卡 1、卡 2 两张实体卡片；开机瞬态尚未归属卡槽的零星蜂窝字节自动按唯一上网卡或系统 `NetworkStats` 校正归并，无法归属时仅作底部文字说明。
2. **ThermoCruise 电池与机身壳温双源交叉校准及热点待机实时只读刷新**：
   - 同时直读 `/sys/class/power_supply/*/temp` 电芯温度与 `/sys/class/thermal/thermal_zone*` 机身表皮/壳温热区（匹配 `shell_*`、`skin*` 等传感器），自动识别毫摄氏度（如 `42000`）、十分之一摄氏度（如 `420`）与摄氏度（如 `42`）三种内核量纲；一旦读数越出合理物理区间 `[-20°C, 100°C]` 立即熔断剔除异常源。
   - **防低温伪装模块致盲**：当设备装有快充伪装模块（如将电池温度人为拉低 `-10°C`）导致电芯温度显著低于机身壳温时，双源交叉校准自动识别偏置并以真实机身壳温估算值接管温控判据；在热点待机或零客户端状态下，传感器看板支持无写盘、无流控副作用的实时只读刷新。
3. **DNS 接管单锁串行与 Captive Portal 门户逃生**：
   - `dns_takeover.go` 与 `dns_forwarder.go` 采用单一互斥锁串行控制转发规则，弱网偶发超时期间通过 `serve-stale` 保持已有解析不断网，上行切网瞬间清空陈旧缓存并重置上游健康探测窗口；对酒店/校园网 Captive Portal 联网探测域名（如 `connectivitycheck.gstatic.com`、`captive.apple.com`、`connect.rom.miui.com` 等）强制直通上游真实响应，严禁返回过期缓存阻断认证页弹出。
4. **活动信号、看门狗与负载测量**
   - `hnc_httpd` 汇总热点接口、近期客户端、屏幕与 WebUI 活动，输出 `run/activity.json`。接口缓存需要当前链路与地址佐证。屏幕未知单独表示，不能据此启动亮屏采集。健康探活不刷新 WebUI 活跃窗口。
   - `hnc_watchdog` 依据活动档位安排巡检，保留链路事件和低频兜底。普通设备限速在同一热点有新鲜的零客户端证据时可以等待首台设备，安全规则与全局策略单独判断。零客户端和关闭热点是两个状态。
   - `/api/power` 中兼容字段 `wakeups_per_min` 表示线程调度次数。采样窗口不足、进程重启或数据过期时依据可用性字段展示。仅凭该接口不能确定设备从深睡唤醒的次数、耗电量或电池损耗。
   - WebUI 沿用液态玻璃、壁纸与底栏的交互方案。设备不支持相关效果时保留可操作的基础样式。离线预览脚本 `tools/ui_mock/fake_api.js` 只供隔离预览使用，成品校验须排除该脚本。
5. **WebUI 资源与重连**
   - 管理器直接读取 `webroot/index.html` 的相对脚本路径。HTTP 入口由 `webasset.Cache.Index` 写入内容摘要，将折射库、护航和 `js/settings_panel.js` 改成按需引用。保留 `js/settings.js` 的公用函数供首页和统计页调用。诊断、设置页完整渲染和配置保险箱仅在需要时载入。
   - HTTP 初始脚本压缩后合计不得超过 700,000 字节。进入设置页时只允许一个在途加载。12 秒仍无结果则显示可重试提示，重试保留内容摘要并使用独立请求地址。失效的旧脚本不能重新安装全局监听器。切换页面、暂停服务或退出后不能靠旧响应恢复已关闭的控件。

   - 护航保留预热。预热挂起、资源超时或重连后，由进入页面或显式操作发起重试。液态玻璃库失败时可在下一次重新绑定后恢复，动画帧不循环重试。脚本晚到时保留原有页面状态和事件处理器。

   - 分析页预绘、换主题和宽窄屏重排只回填已取得的数据。进入页面时按最终子页请求账单或 DPI。翻页过渡内的切换合并到本次加载，离开则取消。后台收到的账单响应保留缓存，返回前台时补读，旧请求不得覆盖新范围。DPI 刚全量加载后跳过与之重合的聚合轮询，后续定时刷新和手动刷新照常执行。
   - 诊断导出在途时禁止二次提交。导出结束按接口结果提示，面板已关闭时跳过写入。列表响应只更新原面板，按最后一次读取为准。

### 统计、计费和控制器的恢复边界

1. `hnc_watchdog` 的设备快照与 `hnc_httpd` 的只读视图共享在线时间窗。显式离线、地址冲突、超期、尚未启用的模拟设备不能据此重新认领流量。近期活动窗口为 90 秒，未来偏差最多 5 秒。`run/online_hours.jsonl` 用整批替换保存在线分钟。写入失败保留内存中的待写批次，突然断电时这部分仍可能丢失。
2. 热点总量来自 `HNC_STATS` 的累计计数。`./bin/iptables_manager.sh` 在同一把锁内读两族及 IPv6 的地址归属和结转记录。采样与归档使用 `run/stats_raw.lock.d`。统计 HTTP 接口在读取前后核对文件代次，按原始 MAC 作差，之后按已确认的别名合并。缺样、回卷和有效零值分别标记。历史保留窗为原始 48 小时、每日汇总 90 天。`data/.hnc-stats-logs` 的轮换只清理由本模块标识并复核的归档。
3. DPI 的按日增量优先读 `data/dpi_history`，仅当该日文件不存在时再查 `run`。`output.OpenHistorySnapshot` 在短读锁下固定已提交的长度，读取期间可追加下一批。当前日和计费月按本地日界切分，枚举 UTC 与本地日期并去重。配额与用量接口按设备比较防火墙累计和 DPI 下限，选择总量较大的一份，收发方向随同该份数据，不能相加或分别取大。
4. 数据故障不会抬高已确认的下限。正常扫描每 15 分钟刷新，故障时按分钟复核。旧版本缺下限字段、同周期已有超额回执且执行记录仍匹配时，可暂保留原约束。人工变更、明确解绑、清除与新周期独立判定。别名文件突然丢失且仍存在已合并的计费下限时，保留已确认来源，待合法表恢复后重算。
5. 卸载通知要与已发布配置、热点接口和代次一致。`limited_device_count` 表示已确认的策略数量，`last_quota_operation` 和 `last_quota_status` 描述最近一次执行。归还仍依赖保存的配额日志与当前值，不能凭计数归零认定已恢复。真实快路径可见性和省电效果需要设备上的流量与耗电对照。
6. 应用日表按本地日期保存，流量与活跃时长各自判断小时键。旧表的单个补零键仍可续记，同一表有多个指向同一小时的键时保留原件并报错。重启后读取已保存时长。若记录或别名不可确认，仅对同日、同一设备和应用已有执行证据的目标保留限制，界面继续显示待核实。跨日保存失败时仅暂存上一份未提交快照供重试。

7. `tzlocal.CivilDate` 只用于生成日期标签，`DayStart` 和 `DateStart` 取得本地日期实际开始时刻。当地午夜可能被跳过或重复。历史按时间戳筛选，连续 24 小时与一个自然日分别计算。旧账总量高于可拆分的来源时，接口以 `split_unavailable` 说明方向缺失。
8. `data/clock_hwm` 记录可信时间的高水位。墙钟允许范围为 1735689600 至 2145916800（UTC 秒），允许回拨 600 秒。看门狗只读，HTTP 服务与 `./bin/hnc_clock.sh` 使用同一数据目录的非阻塞独占锁。正常每 300 秒至多推进一次，写入后核对结果。脚本缺少锁工具时保留高水位，由 HTTP 负责推进。无法读取、链接、非普通文件或超过 64 字节的记录暂停依赖它的记账。
9. 仅格式损坏的普通短文件或确实落后水位时，HTTP 服务在确认系统自动对时且开机已满 10 分钟后尝试重置。未能确认自动对时时，要在同一进程持续观察同一份异常水位满 6 小时。越界墙钟不得用于重置。读回成功才报告恢复。任务失败后保留证据，`run/clock_state.json` 分列可信状态、可读性和待写状态。
10. 长期离线规则清理沿用六小时维护周期。主循环只在热点活动时启动一个可取消任务，不等待清理脚本，也不借用后台任务更新主循环心跳。脚本退出成功、热点状态未变且日期标记读回成功后，当天才停止重复执行。锁忙、暂时失败及超时按 5 分钟、30 分钟延后再试，仍失败则等下个维护周期。配置或依赖错误直接等下个维护周期。
11. `/api/dpi_state`、聚合接口与自检共用采集证据判定。启动能力、当前采集和硬件转发风险分别显示。短期转发提示按启动标识、接口代次和剩余采样寿命判断，重新读取不会刷新采样时刻。详见 [统计与应用接口](docs/API.md#4-统计)。

### 离线证据与清理边界

- 设备表始终只有看门狗写入。HTTP 的只读邻居回退按接口代次和原始观察时间判断，接口变化或旧快照重读不会延长在线时间。设备表和派生表均已发布、仍属同一代时才可补发刷新回执。若任一表丢失或被替换，先重新获取并发布。
- `data/rule_seen.v1` 按真实观察保留有控制记录的设备。每小时限制写入频率，展示只采用已核实的时间。自动回收在规则记录时间、观察时间加一小时的余量、首次建立或异常恢复的保护起点中取较晚值。`run/rule_seen.pending`、同次开机时钟异常或记录不可读时不按过期处理。
- `./bin/cleanup_stale_rules.sh` 在门禁外解析严格快照，先持有 TC 锁再取全局门禁，核实接口、双栈打标、应用父类和设备归属。撤销和读回成功后，`./bin/hnc_json` 在写锁内再次核对代次，才允许删除配置行。中断时保留原来的规则或重放凭据。不以命令发出作为完成依据。
- 手动确认使用 `cleanup_offline_confirmed`。默认只返回本次页面可隐藏的地址。永久撤销要求同一批的显式名单和确认值，单设备撤销复用上述核验路径，跳过自动期限和孤儿清理。每批上限四台，逐台读回比对整表差异。操作不更新在线表，不删除手动名称。
- 手动和自动清理都保留已关闭但仍有速率目标的规则。只有当前接口、当前 ifindex 的全零 `none` 弱网回执允许进入撤销流程。撤销后及 JSON 提交时都必须核实回执已消失。新产生的回执会中止本次删除，即使也是零值。
- `./bin/cleanup_stale_rules.sh` 和 `./bin/tc_restore_plan.sh` 为每次快照创建含进程号和随机后缀的私有目录。正常退出自行释放。看门狗每六小时检查一次，最多检查运行目录前 2048 项、64 个候选，最多回收 16 个。进程已退出且静默至少十分钟才参与回收，逐项核对目录、所有者、文件名和代次。旧目录缺少进程号、进程仍在、权限不明或存在额外文件时保留。

### 本机暂停与恢复

管理器通过 `window.ksu.exec` 调用 `./bin/hnc_control.sh`。无副作用的双行探测用于选择桥接签名，实际变更命令只执行一次。浏览器与远程 HTTP 接口不能执行这一控制命令。

- `pause` 先持有独立目录锁并原子写入 `data/hnc.paused`，使开机、哨兵和看门狗路径停止补拉。清理 HNC 网络规则并核验剩余进程后，标记由 `pausing` 变为 `paused`。失败保留标记，允许人工重试。
- `resume` 从已安装模块启动 `./service.sh`，检查进程身份和本机健康响应。原先处于暂停状态时，启动失败会尝试恢复暂停。暂停标记与控制锁独立于临时目录 `run/`。
- `./bin/hnc_tc_tuning.sh` 按本次启动和接口实例记录可恢复的调优值。清理仅回写仍处于 HNC 目标值的设置。MTK 平台开关、Android 全局设置和 C 端 BPF 配额分别核验，不能相互代替成功证据。

### 本机自训的生命周期

`self_policy.json` 保存用户意图及快训截止时间。由 HTTP 服务统一计算运行开关，启动脚本不根据历史授权直接开启采集。亮屏模式要求明确的亮屏证据。限时快训允许息屏继续，启动和恢复配置时按剩余时间安排到期。已有活动采样顺便检查墙钟期限，避免深睡期间单调时钟暂停导致额外采集。状态变化才更新运行快照，避免轮询面板反复触发 inotify。停采时 dpid 释放采样器并清除计数基线。

## 六、目录结构契约

### 6.1 模块安装目录（只读挂载：`/data/adb/modules/hotspot_net_ctl/`）

安装期 `./customize.sh` 与启动期 `./post-fs-data.sh` 会自动检测并停用历史旧模块目录 `hotspot_network_control`，防止新旧模块双实例冲突：

```text
/data/adb/modules/hotspot_net_ctl/
├── module.prop                         # 模块版本与元数据 (id=hotspot_net_ctl)
├── customize.sh                        # 安装期 ABI 强校验 (./bin/hnc_arch.sh) 与黄金回滚快照准备
├── post-fs-data.sh                     # 权限收敛 (0700)、跨重启失效锁清理、同步运行文件至 /data/local/hnc
├── service.sh                          # 挂载 32MB tmpfs、环境探测、fork_probe 选路、本机防火墙恢复与守护进程拉起
├── action.sh                           # 模块管理器操作按钮入口 (免密打开本机 WebUI / 配对指引)
├── uninstall.sh                        # 卸载清理热点与本机双域规则及运行时残留
├── LICENSE                             # GPL-3.0-only (用户态) / GPL-2.0-or-3.0 (eBPF) 许可证
├── daemon/hnc_httpd/hnc_httpd          # Go 控制面主网关 ELF
├── bin/                                # 原生二进制 (hnc_dpid / hnc_watchdog / hnc_launcher / fork_probe /
│                                       # hotspotd / hnc_ipc / mdns_resolve / hnc_clsact_ctl / hnc_tc_ingress /
│                                       # hnc_clsact.o / hnc_applabel.dex / hnc_pkg_abi) 与运维脚本 (./bin/*.sh)
├── data/                               # 内置只读规则分包 (dpi_rules.d/*.json)、JA4 指纹库、OUI 与归属库
└── webroot/                            # WebUI 静态资源 (index.html / changelog.html / json-health.html / css / js)
```

### 6.2 运行时工作目录（读写隔离：`/data/local/hnc/`，权限 `0700`）

```text
/data/local/hnc/
├── daemon/hnc_httpd/hnc_httpd          # 运行期独立副本 (跨 Mount Namespace 稳定执行)
├── bin/                                # 运行期二进制、脚本 (含 ./bin/self_firewall_sync.sh) 与 /data 工具链垫片
├── webroot/                            # 热同步 WebUI 静态文件
├── etc/                                # 用户自定义配置 (跨版本刷机保留)
│   ├── dpi_config.json                 # hnc_dpid 抓包参数配置
│   └── dpi_rules.d/*.json              # 同步规则分包 + 99-user-custom.json 用户高优覆盖规则
├── data/                               # 持久化配置与受配额保护的历史数据 (UFS 闪存)
│   ├── devices.json                    # m4_owner.go 唯一原子写盘
│   ├── rules.json                      # 限速 / 黑白名单 / 全局整形主配置
│   ├── self_firewall.json              # 本机守护 UID 四档防火墙与直连 DNS 管控配置
│   ├── device_names.json               # 设备备注名映射
│   ├── stats/                          # 跨日/跨月 SIM 与设备流量账单 (硬上限轮转)
│   └── self_studio/                    # 本机真值自训练样本与中间集 (硬上限轮转)
├── run/                                # 32MB tmpfs 瞬态内存盘 (重启清空, 禁放历史累积大文件)
│   ├── shm_vector.bin                  # 16384B seqcount_latch 双槽共享内存 (v3, 含 HostFlows 双域流拆分)
│   ├── dpi_state.json                  # DPI 实时快照与共享内存回退源
│   ├── httpd.pid / dpid.pid / dpid.child.pid / watchdog.pid / hotspotd.pid / dpid_guard.pid
│   ├── hotspotd.sock                   # hotspotd 本地 UNIX 控制套接字 (0600)
│   ├── local_admin.secret              # 本机免密管理凭据 (0600)
│   └── capabilities.json / iface_detect.json / root_env.json / offload_guard.json
└── logs/                               # 轮转运行日志 (service.log / httpd.log / dpid.log / watchdog.log / tc.log)
```

## 七、构建与质量门禁闭环

每次代码、规则或文档变更进入 `.github/workflows/build.yml` 时，均须通过全套自动化门禁：

1. **标签强一致、静态语法与老坑门禁**：Tag 推送或手动发版强制校验标签与 `module.prop` 的 `version` 完全一致；全仓 Shell 脚本 `sh -n`、前端独立脚本与 HTML 内联 `<script>` `node --check`、`sh ./bin/version_consistency_check.sh`、`sh ./bin/pitfall_lint.sh`、`sh ./bin/ci_preflight.sh`（含全仓零 Emoji Unicode 扫描与 `arm64` ELF `16KB` 页对齐校验）。
2. **双架构编译与结构体/数组步长对齐测试**：`daemon/hnc_httpd` 与 `src/dpid` 的 `go vet ./...`、`go test ./...`、32 位 `GOOS=android GOARCH=arm GOARM=7` 编译与 64 位原子字段（含结构体切片/数组步长 `sizeof % 8 == 0`）对齐测试，以及 `sh ./test/run_all.sh` 全套单元测试。
3. **双架构全组件现编与成品包纯净度核验**：每次 CI 从源码全新编译 `arm64-v8a` 与 `armeabi-v7a` 全套 6 大核心组件及全部辅助二进制/DEX，打包前执行 `sh ./bin/inject_version_to_docs.sh` 注入版本占位符并用 `HNC_RELEASE_CHECK=1 sh ./bin/version_consistency_check.sh` 复核，在打包前以默认 HTTP 首屏 700 KB 为门槛压缩经典脚本，最后对双架构刷机包分别运行 `sh ./bin/artifact_sanity_check.sh` 强制校验全套编译产物齐全、字节级路由标记、架构纯净度并拦截 `fake_api.js` / `tools/` 混入刷机包。

## 模块更新通道

更新入口位于 WebUI 设置页。手动检查通过已鉴权的 `/api/module_update` 读取两个固定 GitHub 源，限制响应体大小和请求超时，检查版本名称与版本码匹配，拒绝重复字段和重定向。当前安装版本取自本次响应的服务端。HTTP 只读检查与管理器订阅分开，用户主动切换订阅时由本机桥接调用 `./bin/hnc_update_channel.sh`。升级安装按模块 ID、架构和旧的官方地址判断是否保留 Dev 订阅。通道指针与发布顺序见 [API 文档](docs/API.md)。
