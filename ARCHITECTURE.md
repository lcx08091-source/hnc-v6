# HNC 内部架构手册

> HNC 6.5 的模块边界、状态流转和数据面约束。本轮验证范围见 [RC3 说明](docs/v6.5/08-rc3.md)。历史记录见 [RC2 验收报告](docs/v6.5/07-rc2-gate.md)、[早期 6.5 验收报告](docs/v6.5/04-v6.5-release-gate-report.md)、[6.2 开发记录](docs/WORK-v6.2.0.md)、[6.3 开发记录](docs/WORK-v6.3.0.md)与[兼容性矩阵](COMPATIBILITY.md)。

**版本**: {{VERSION}} <!-- ./bin/inject_version_to_docs.sh 打包阶段自动注入, 仓库内切勿手改实值 -->
**最后更新**: {{DATE}}

## 一、全栈架构总览（6 大核心原生组件 + 辅助工具）

HNC 使用 Go 1.27 实现控制与分析，C 和 eBPF 负责部分内核交互及进程管理。源码面向 `arm64-v8a` 和 `armeabi-v7a`。能力由当前内核、ROM、管理器、接口和实际回读决定，设备型号只用于安排复测。

### Dev RC3 的运行与核验

| 路径 | 谁负责 | 如何确认 |
|---|---|---|
| 热点与设备 | `hotspotd` 发现网络，巡检服务汇总接口和客户端，HTTP 服务发布快照 | 当前接口名、接口索引和采样时间共同决定结果能否沿用。离线设备保留控制记录，停止累计实时速率 |
| 能力 | `./bin/capability_probe.sh` 与 `./bin/qdisc_caps.sh` 写入配套记录，`hnc_httpd` 校验并提供自检 | 设置页读取当前热点的能力。主动复测要对照本轮标识，状态未知、部分完成和队列可用分开表达 |
| 策略 | 总带宽控制合并手动和自动目标。原生 Netlink 与兼容脚本按方向处理热点口和 IFB | 分开记录上限和是否启用总控。变更时校验受管整棵队列树的保底、上限、归属和接口代次，保留单台原有设置。无法确认归属时停止改写 |
| 实际效果 | 内核队列执行规则，设备详情读取队列与字节增量 | 即使队列存在，硬件转发也可能影响观测。对同一时间窗的客户端实收按方向求和，再与全局目标对照 |
| 采集与历史 | 独立 `hnc_dpid` 采集流量特征，HTTP 服务合并统计和配额 | 区分样本新鲜度、采集状态和识别结论。临时停采不等于网络无流量，应用标签也不证明所有连接都归类准确 |
| 启动 | 管理器安装模块，`./service.sh` 准备运行副本，看门狗与启动器维护进程 | 管理器安装版本、当前运行版本和可回退快照各自独立。先核对服务探活及回退记录，再判断升级结果 |

真机操作与旧包退回见 [RC3 检查清单](docs/v6.5/08-rc3.md)。保留同一版本的二进制、脚本和页面，尤其不要混用不同代的共享内存读写端。

### 后台任务的生命周期

- `hnc_dpid` 的 `runDaemon` 持有服务锁、PID 和退出清理。`daemon.serve` 协调监听、后台任务和关停。每轮 `captureAttempt` 持有本轮采集句柄与任务，先取消并等待退出，再关闭和清理。接口切换与可恢复失败分别执行换绑和退避。
- 双卡报表按请求读取需要的历史日期，复用同一批日账做覆盖核对与汇总。当前未落盘的采样与历史快照分开处理，不跨请求保留读数。
- 小时趋势只为每个 MAC 暂留相邻时刻的计数。发现更早的样本时，丢弃本轮小计，重读排序后再归并。查询前后都要核对文件代次。固定行格式可直接解码，扩展行仍交给完整 JSON 校验。

### 再次升级时的回退快照

`./bin/hnc_rollback.sh` 优先核对上次回退回执与固定版本。成功恢复配置后，还会尝试用 `data/rollback.restored` 硬链接绑定 `.prev/.hnc-snapshot`。旧版覆盖安装同时清除回执与固定状态时，只有快照身份、原生配置清单和运行文件等仍可核实时，才在下一次升级前用当前配置刷新快照。保留原程序文件。硬链接不可用或证据不足时，保留原有保护条件。备份和回退不承诺恢复未提交的计量数据。

### 用量从采样到配额

1. **设备计数**由 `hnc_watchdog` 合并。`data/devices.json` 只有一个运行期写者。`stats_families` 的四列依次是 IPv4 下载、上传及 IPv6 下载、上传。`stats_carry` 给出对应列已核实的结转。看门狗按 IPv6 地址追踪下行，地址退役和计数器清零分开处理。保留 `stats_at_ms`，仅缓存的读数不能刷新差分基线。兼容的三列设备表不变。
2. **热点趋势**由 `./bin/stats_sample.sh` 采样，`./bin/stats_rollup.sh` 按原 MAC 封账。读者先分设备求差再合并别名。设备地址、接口和归属代次界定两次读数是否能比较。归档记录保留实际覆盖的起止时刻，`run/stats_last_date.start` 是可重建的日界提示。旧数据不具备的凭据不会被当成零。
3. **应用历史**由 `hnc_dpid` 在采集写锁内按设备、应用、事件时刻归集。历史采样器在锁外先发布 `data/dpi_history/stats.pending`，再按 UTC 日追加并核实偏移和末尾字节。重启前已经同步的前缀不重复写。`stats.write_err` 表示写入异常，`stats.gaps` 单独保留无法完整补回的时段，读取上限 8 KiB。跨越容量时按整行分批，进程中断可能损失尚未持久化的尾部。流事件归属和应用活动时长是两种口径。
4. **设备配额**由 `hnc_httpd` 结合账期、设备计数与应用历史下限决定。对同一段用量选合计较高的一整份上下行，禁止把两份读数相加。合并与拆分用历史文件的已确认前缀分段，同代缺测恢复后共用同一份实测累计。移交前缀无法核实时提示缺口。首次有效零值起点、已结算段和告警状态需要跨重启保留。 等待策略锁后再确定本轮时间，避免在日界前提前消费次日快照。改结算日时合并有明确起止时间且互不重叠的已结分段，不能精确切分的部分保留缺口。
5. **本机双卡**按物理槽位核对在位订阅。首装基线、开机后重建、接口晚到、换槽和系统校准分别处理。无法唯一匹配卡槽的流量仍属于蜂窝合计。按可用窗口报告来源及覆盖情况。读取报表不能把上一个窗口的数据写回当前账期。 设备控制器通过短读锁提供上次生效的结算日来源。单次查询只读取一份套餐配置，遇到重复、大小写冲突或无法确认的继承来源时返回不可用。
6. **应用限时**按可观测的流量增量估算活跃时长。连接表采样与新建、结束事件来自不同读取路径。通知的接收时刻不能单独证明端口复用。已计量的首帧要与后续读数及终值核对，缺报时无法还原完全不可见的流量。

设备计数、应用识别和本机网卡分别观测不同对象。它们可以交叉核对，不能互相替代。具体可用性与取值约定见 [API 第 4 节](docs/API.md#4-统计)。

### 本机蜂窝信息的边界

缓存评估、主动采样、时延测量与网络偏好使用独立的本机 POST 接口。均校验授权及请求来源，响应禁止缓存。前端只能选择固定操作。小区测量不写入历史、备份或诊断包。时延比较只保留有期限的内存摘要。

`/api/radio/lock` 的当前小区流程使用 `RadioCards` 的 `SERVING_MAP` 核对上网卡、移动数据制式、定位和通话状态，再从绑定到对应订阅的 QMI 客户端取得样本。样本到期不续期，写入前重新核对小区、目标和卡槽。读到同卡同字段被第三方替换后记录失去归属，后续即使读回相同目标也不再代为撤销。

对原 5G 小区锁状态仅有回执的试用，只有匹配试用目标才允许撤销。若撤销后连续两次仍只有回执，`radio_trial.pending` 保留本机提醒。重启后重新签发提醒编号，用户关闭提醒不下发基带操作，也不能证明已解锁。待核对期间保留仍可用的本机服务入口。

`/api/radio/survey` 分开准备、运行和取消。准备阶段不查询电话服务，运行只接受服务端签发的单次凭据。限制同时操作和请求频率，关页、切后台、请求断开和服务退出均有中止路径。运行时调用已有 DEX 中的一次性 `RadioSurvey`。助手在已解锁的主用户下检查定位与通话状态，向 Android 请求当前数据卡的新测量或单次搜索。它不修改授权、选网、定位或频段。按原语义保留部分搜索、过期、无数据及未确认状态。父进程先关闭输入管道通知助手停止，再按截止时间回收进程组。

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
       | (v4 会话与双域流)  | (唯一写盘契约)           | + clsact 状态对账    v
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
| 2 | `hnc_dpid` | `src/dpid/cmd/dpid` | `bin/hnc_dpid` | Go 1.27 | 不解密深度包检测（SNI/JA4/QUIC/ECA-SPLT）、威布尔半马尔可夫前台识别、`LeakGuard` 与 L2 `self_capture` 明文深度审计（含 `CREDENTIAL` 与 ISO 7064 `ID_CARD`）、双域流拆分与 `shm_vector.bin` v4 写端 |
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
2. **`hnc_dpid`（深度包检测与共享内存 v4 写端）**：
   - 基于 `AF_PACKET` 与纯 `epoll` 事件驱动捕获双栈流量，无需安装中间人根证书即可提取 DNS CNAME 链、TLS ClientHello SNI 与 JA4 指纹、抗后量子分片 QUIC Initial 与 QTP 传输参数、前 8 包方向与包长序列（SPLT），以及 120ms 门控时间因果突发传播。
   - 默认启用威布尔半马尔可夫「智能防抖」前台意图识别模型，支持长视频分段缓冲保持、语音/音乐伴随轨解耦与锁屏防后台推送篡位。
   - 内置 `LeakGuard` 与按需 L2 `self_capture` HTTP/DNS 明文深度载荷审计引擎，非阻塞检测未加密请求中的手机号、IMEI/OAID、精确经纬度、MAC（硬过滤 Android 占位假 MAC `02:00:00:00:00:00`）、高危鉴权凭据（`CREDENTIAL`，设短业务 `sid` 长度与熵值门槛防误报）及通过 ISO 7064 (MOD 11-2) 强校验的二代身份证号（`ID_CARD`）；自动旁路 `tun+`（如 `FlClash`）代理虚拟接口二次重抓消除三重重复告警。
   - 在连接追踪与共享内存发布层将热点下游转发流（`hotspot_flows`）与宿主本机流（`host_flows`）正交隔离，连接级速率严格统一字节/比特量纲换算（杜绝 `B/s` 与 `bps` 8 倍错位），并对进入 `TIME_WAIT` 态的本机连接保持原套接字 UID 归属而不误归入 `UID 0`；接口未就绪时通过可恢复错误判定自动退避重试，避免永久滞留盲模式。
3. **`hnc_watchdog`（生命周期巡检与单一设备写盘者）**：
   - 通过 Linux `pidfd` 与 `run/*.pid` 心跳时间戳巡检各守护进程存活状态；监听热点启停与上下行接口切换，驱动数据面规则重放与自愈。
   - 内嵌 `m4_owner.go`（调用 `src/dpid/devscan` 与 `src/dpid/devname`）订阅 `RTNLGRP_NEIGH` 内核邻居事件（配 `500ms` 读取超时、`512KiB` 缓冲、`ENOBUFS` `1 Hz` 限流全量重同步与 `1s..30s` 指数退避重连），作为全系统唯一合法写盘者原子更新 `/data/local/hnc/data/devices.json`。
   - `m4_ports.go` 对照接口编号、队列归属和 Wi-Fi 共享角色，确认本次会话的额外下游。接口更换后重新核实。设备表可包含这些下游，抓包仍有自己的接口范围。应用标签只在采集证据对应当前地址时采用。
   - `devices.json` 发布成功后，`m4_stats_hint.go` 合并新增归属和 IPv6 地址通知，异步调用 `iptables_manager.sh ensure_stats_online add_only`。增补时若 IPv6 地址在两台在线设备间换主，先将已读到的旧计数结转给原设备，确认旧规则删除并重装后才发布新归属。邻居通知前的流量无法从同一个累计值中精确分拆。普通采样保持 300 秒，无客户端时按活动证据放宽到 900 秒。其余退役地址结转、离线清理和重复项回收由完整维护处理。
   - `src/dpid/devscan/stats.go` 的 `stats_binding` 区分地址绑定代次。`stats_families` 按 IPv4 下载、IPv4 上传、IPv6 下载、IPv6 上传保存累计字节，已包括退役地址结转。新旧绑定之间不能直接做差。复用读数要区分采样时间和发布时间。既有读数无法还原采样间隔内未被观察到的复位。
4. **`hnc_launcher` + `fork_probe`（C 原生启动器）**：
   - 现有基准环境观察到 Go 的进程创建调用可能返回 `EPERM`。`./service.sh` 用 `hnc_launcher` 守护 `hnc_dpid`。C 启动器在 `run/dpid_guard.pid` 持有单实例锁，并登记 `run/dpid.child.pid`。只有取得 `run/dpid.lock` 的 dpid 实例发布 `run/dpid.pid`。停止时核验进程身份，等待子进程退出并回收。单独看到 PID 文件不足以证明服务存活。
5. **`hotspotd` + `hnc_ipc` + `mdns_resolve`（硬件卸载控制与辅助解析）**：
   - 监听热点链路状态变化，维护 `0600` 权限的 `run/hotspotd.sock` 本地控制套接字（供 `./bin/device_detect.sh` 或 `hnc_ipc` 查询状态、触发刷新与卸载切换），并在受控设备生效瞬间协同压制高通 BPF `tether_limit_map` 与 `tether_downstream4/6_map` 硬件快路径。
   - `hotspotd.pid` 由持锁的 C 进程自己发布。看门狗可以认领正在运行的进程，但不能原子替换此文件，否则新进程会对另一个 inode 加锁。`dpid.pid`、`dpid_guard.pid` 也由各自的持有者发布。回收锁和重复进程前复核所有者及进程启动时间。
   - 上游探测最后才使用 `/proc/net/route`。与其他探测路径一样，先排除已知下游、VPN 和隧道接口（含 `ppp*`）。只在目的地与掩码均为零、处于 UP 状态的默认路由中选择最低 metric 对应的上游。多个候选接口并列最低时返回不确定。
   - `mdns_resolve` 提供轻量级局域网多播主机名辅助解析。
6. **`hnc_clsact_ctl` + `hnc_tc_ingress` + `hnc_clsact.bpf.c`（内核 eBPF 与入站控制）**：
   - `hnc_clsact.bpf.c` 针对 Linux 5.10 ~ 6.6 Verifier 及 32 位 ARMv7 `NET_IP_ALIGN=2` 严格对齐硬化：支持双层 VLAN（802.1Q/QinQ）剥离、4 层有界 IPv6 扩展头遍历并豁免 ICMPv6 NDP/RA/MLDv2 报文、按 `mac_mark_map` / `ip_mark_map` 执行双栈双向着色、写入 `PERCPU` `dev_stats_map` 槽位字节计数、在进入 `ifb0` 前为实时游戏/语音小包预提权，并统一返回 `TC_ACT_UNSPEC (-1)` 使后续 `prio 2` 过滤器继续串联执行。

## 二、进程间契约与存储分层

### 2.1 `CoreHub` 任务队列与向量快照

`CoreHub` 创建四个有界队列。`GET /api/vector_sync` 返回的 `bulkheads` 用 `wired` 和 `coverage` 标明各队列是否接入生产任务及其覆盖范围。队列空闲只能说明当前没有积压。排查业务失败时还要看 `work_lanes` 中对应的执行记录。

| 队列 | 工作范围 | 执行与回退 |
|---|---|---|
| `dataplane` | 异步提交 clsact 同步、IPv6 同步派发和应用限速脏标记等副作用 | 队列已满、熔断或没有匹配的活动实例时，由调用方同步执行。检查 `dataplane_side_effects` 的拒收和执行结果。原生写入和脚本调用另见 `dataplane_actor` 与 `shell_exec` |
| `dpi_shm` | 读取 DPI 共享内存向量 | 校验共享帧。读取失败时检查 JSON 回退状态和原因 |
| `android_bridge` | 已接入的 Android 桥接命令，如无线评估的 `dumpsys` 查询 | 默认超时 2 秒，调用者可指定超时。连续超时触发熔断后退避 45 秒 |
| `storage` | 预留队列，`wired=false` | `rulesStore.Mutate` 先取进程内互斥锁，再取跨进程 JSON 锁，在锁内读取最新规则并写回。检查 `work_lanes.rules_store` 的 `submitted`、`completed`、`failed` 和 `last_result` 判断这条写入路径的状态 |

启动时先构建快照，再开放监听。`CoreHub.Snapshot()` 通过 `atomic.Pointer[WorldSnapshot]` 无锁读取指针。`GET /api/vector_sync` 的处理函数通常直接返回预编码的 JSON。刷新循环未运行或暂停且快照已过期时，请求可触发一次后台刷新。快照为空时才同步补建，预编码内容缺失时现场编码。完整请求还经过访问控制、鉴权和日志中间件。日志文件可用时会写入 `logs/httpd.log`，这不代表每次请求都会触发物理落盘。指针读取的成本不能代表完整请求的延迟。

### 2.2 `m4_owner.go` 单一写盘契约与内存合并层

最后一个 IPv4 候选撤回后，先从统计和解析地址集合移除该地址。展示名册保留设备身份和备注，等原节拍完成一次同接口的完整邻居扫描再撤销展示地址。普通 STALE、读取失败和旧接口的空快照均不能判定撤址。重连取消复核，权限受限时按既有 30 秒退避。确认地址已撤回和 90 秒离线宽限是两个独立判断。

有可信的活动记录、WebUI 活跃且有在线客户端时，看门狗在原循环内检查当前地址归属。邻居长时间不变也会按至少五秒的间隔补采两族计数。读错保留上次可信数据并等待下一次机会。相同内容不重写，补采不推进设备最后在线时间。HTTP 速率循环对有效样本做差，首个样本只建基线。前台两份新鲜设备表以发布时间差换算速率，消除两秒读取一次造成的四秒、六秒交替。时间无效、重复、回退或校时时改用单调时钟。手动刷新仍走原有回执路径。

- **唯一写盘者**：`/data/local/hnc/data/devices.json` 在运行期仅允许由 `hnc_watchdog` 内的 `m4_owner.go` 写入（扁平小写 MAC 到包含 `ip`、`mac`、`hostname`、`hostname_src`、`iface`、`status`、`last_seen` 和可选计数的对象映射）。主动刷新通过写入 `run/devices.refresh` 随机凭据并等待 `run/devices.refresh.ack` 回执完成握手。
- 设备计数按地址归属合并。取数失败、同一地址存在归属冲突或双栈只读到部分计数时，不能把缺口视为计数器归零。没有可信值时成对省略 `rx_bytes` 和 `tx_bytes`。五秒间隔内重发邻居信息时，复用的计数带有原采样时间 `stats_at_ms`（Unix 毫秒），配额按该时间确定所属周期，前台速率按实际采样间隔换算。看门狗读取失败后若仍有同一归属的完整累计值，会附带 `stats_cached: true`。HTTP 服务保留该值供展示，速率和配额等到下一次实测才更新差分基线。展示速率与配额分别维护基线，前者跨接口或长时间中断后先重新采样，后者保留可信累计。
- **只读应急合并**：`hnc_httpd` 绝不回写 `data/devices.json`。当 `ACTIVE` 态下文件超期或刷新回执超时时，`hnc_httpd` 以 2 秒冷却周期从内核 Netlink 邻居表只读提取在线条目，在内存深拷贝中叠加 `data/rules.json`、`data/device_names.json` 与实时速率后返回前端。

### 2.3 `run/shm_vector.bin` 16KB 双槽无锁共享内存契约（`SchemaVersion = 4`）

`src/dpid/shm` 与 `daemon/hnc_httpd` 通过 `/data/local/hnc/run/shm_vector.bin` 交换快照。写端检查路径与映射身份，读端核对帧格式、序列与新鲜度。失效后重新打开，缺少有效来源时报告不可用。

1. **固定 16384B 页对齐双槽布局**：总大小严格锁定 `16384` 字节（匹配 Android 15/16 `16KB` 内存页），划分为 `[0..64)` 顶层控制头、`[64..8224)` Latch Slot 0 与 `[8224..16384)` Latch Slot 1，采用 `seqcount_latch` 奇偶序列号双缓冲机制。
2. **帧头和槽内会话**。读端核对 `Magic=HNCVSHM1`、`SchemaVersion=4`、字节序和尺寸，再校验槽序号与 `CLOCK_BOOTTIME` 新鲜度。槽内 `[60,64)` 为独立的本机连接数 `HostFlows`。设备区最多 126 行，每行 64 字节。原保留区 `[8128,8136)` 写小端热点会话号，`[8136,8152)` 写 16 字节接口名，最后 8 字节仍为槽尾序号。主槽和备用槽各自携带会话，无需根据墙钟时间推算归属。
3. **32 位 ARMv7** 共享帧内的 64 位字段按 8 字节对齐。发布与读取使用原子操作和固定偏移，跨编译的测试包检查类型和布局。实际原子访问与 16 KiB 页兼容性仍须在对应设备上验证。
4. **兼容读取**。v1 至 v3 帧不能证明热点会话，v4 读端拒绝这些旧帧。写端按当前布局重新初始化。帧有效但热点已换代或接口已切换时，丢弃原热点设备和连接数，保留独立有效的本机连接数。支持 JSON 回退的接口还需验证 `run/dpi_state.json` 的会话、接口与新鲜度。来源不足时报告不可用。

### 2.4 HTTP 后台恢复与静态资源

JSON 文件经路径、类型、大小检查和限长读取后，按 SHA-256 摘要、长度及解码方式复用只读解码结果。相同内容的后续采样仍返回本次文件时间。路径失效或读取失败时清除旧缓存。管理写入按身份共用 60 秒内 60 次的滑动窗口。超过配额时 HTTP 429 的 `Retry-After` 和 `retry_after_sec` 一致，WebUI 提示等待，不重发写入。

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
- 仅有 ingress police 时，同一热点口、同一设备的 IPv4、IPv6 和标记匹配共用一次动作的令牌桶。优先使用可核对高位标记的 `fw` 建立动作，读回内核分配的索引后再绑定各源地址。不支持 `fw` 时以首个来源建立动作，双栈计划在写入第二族前记录两族优先级与已核实的索引。中断后仅回收能证明归属的规则。逐项核对来源、优先级、速率和共享关系，不能仅凭优先级认领外部规则。IPv6 同步与已提交规则的恢复会更新地址集合。
- 参数以 kbit/s 下发，存储和界面的 Mbit/s 按 1000 换算。设备下行校准仅作用于启用根 HTB 的正速率。兼容模式 100%，精准模式未自定义时 85%，自定义范围 50% 至 120%。上行和清零不乘校准系数。
- `netem` 与应用队列争用同一设备叶子时返回冲突，不能删除仍在使用的子树。锁繁忙、能力缺失和部分应用分别回报。失败时保留所属资源的重放记录，再次执行前核对状态与代次。
- 弱网与 SQM 变更先保留可重放的原策略，再修改内核。重放过同一策略的多个热点口按各自的接口代次核对，共用的 IFB 只处理一次。清除弱网已核验、SQM 明确不受支持时保留清除结果和 SQM 意图，返回部分完成。执行错误或写盘失败仍按原策略补偿。

### 3.3 `RootShaperArbiter` 统一根带宽仲裁与 HTB 队列树

原生 Netlink、批处理和脚本在一次整形中使用同一档位。下行和上行分别核对根类速率、上限及两个桶的传输时间刻度。档位进入去重条件，保持速率切档仍可执行。10 Mbit/s 下兼容档的桶深为 25 KiB，精确档为 10 KiB。关闭整形时复位到 1000 Mbit/s 和 200 KiB。设备下行比例不参与全局速率计算。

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

设备限速重复提交时，仅对经内核回读证明匹配且归属明确的对象省写。详情页按需调用 `GET /api/dataplane_verify`，将配置、内核上限和采样增量分开显示，首样本、方向或身份不明时不报告命中。IPv6 邻居宽限复查复用原串行队列，在当前会话和接口代次下由 `./bin/v6_sync.sh` 持锁重读。已恢复的地址保留，监听结束取消待办，原周期核对仍保留。

停服时 HTTP 服务先拒绝新的辅助任务，立即取消普通命令。已经登记的后台 `./bin/v6_sync.sh` 单独保留最多一秒，在原有五秒停服预算内通过退出处理释放 `tc_action.lock` 和 `v6_sync.lock`。一秒到期仍未退出时按原路径回收进程组。清理不能跳过锁归属与代次检查。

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

清理或关闭热点时，`./bin/cleanup.sh` 及其辅助脚本校验父链、匹配条件、接口代次、`run/tc_root_owned_*` 等证据。遇到无法证明归属的资源停止对应操作并保留恢复信息。复核需覆盖其他模块的规则和已更换设备的同名接口。`restart` 仅在完整清理和双栈规则读回都成功后启动服务；失败返回非零，保留恢复信息供再次清理，不能让启动与未完成清理并行；卸载归还失败且持有 IPC 凭据时保留热点服务端，供再次清理。

看门狗先核验根队列和防火墙，再通过现有巡检检查在线设备的下行 HTB 类和已核验 IFB 上的上行类。记录限速设备上次确认的 IPv4 归属，在晚到、重新上线、换址或地址转租时按当前设备表重放。租约记录只用于触发检查，不作为 tc 的地址来源。设备类缺失或租约变化时，与 WebUI 的手动修复共用 `tc_manager.sh restore <iface>`，保留根队列。根队列或防火墙丢失仍走完整恢复。数据面诊断区分用户设置、内核 HTB 上限与实际采样速率，读取失败时报告不可用。HTTP 服务的 `internal/tcstats` 负责解析 Shell 回退的统计输出。

### 3.5 DPI 的采集、重载与可见范围

- 单个事件独占一块地址存储，IP 与 MAC 各段独立限容。两个发布通道在同一热点绑定内共享 10 秒的连接表采样窗口。失败清除旧结果，换代重新采样。没有绑定时不复用。
- DPI 规则按文件名分层。先核对分包摘要，变化时重新读取、编译并核对整份清单，再整体发布规则和索引。已生效的分包读取或解析失败时保留上次可用快照，五秒后或收到下一次通知再试。显式删除、初次加载的坏分包和更新中断分别处理。
- 热点绑定内的 `stats.quic_handshakes` 属于已识别握手事件，既不混入本机采集，也不与 TLS 事件重复相加。API 用 `quic_available` 与 `udp_443_visibility` 表达证据范围，过期或旧版缺字段时省略计数。共享内存保持原布局。
- 本机采集以磁盘授权为准。监听通知按类型合并，消费时仍可接收新的变更。停采后归因和接口复查停表，目录监听失败时保留退避补查。前端离开有实时需求的页面后停下本机流量计时器。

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
   - 管理器直接读取 `webroot/index.html` 的相对脚本路径。HTTP 入口由 `webasset.Cache.Index` 写入内容摘要，将折射库、护航和 `js/settings_panel.js` 改成按需引用。保留 `js/settings.js` 的公用函数供首页和统计页调用。诊断、设置页完整渲染和配置保险箱仅在需要时载入。其中 17 个仅供设置使用的行渲染函数随面板一同载入，避免增加首屏脚本开销。
   - HTTP 初始脚本压缩后合计不得超过 700,000 字节。进入设置页时只允许一个在途加载。12 秒仍无结果则显示可重试提示，重试保留内容摘要并使用独立请求地址。失效的旧脚本不能重新安装全局监听器。切换页面、暂停服务或退出后不能靠旧响应恢复已关闭的控件。

   - 护航保留预热。预热挂起、资源超时或重连后，由进入页面或显式操作发起重试。液态玻璃库失败时可在下一次重新绑定后恢复，动画帧不循环重试。脚本晚到时保留原有页面状态和事件处理器。

   - 分析页预绘、换主题和宽窄屏重排只回填已取得的数据。进入页面时按最终子页请求账单或 DPI。翻页过渡内的切换合并到本次加载，离开则取消。后台收到的账单响应保留缓存，返回前台时补读，旧请求不得覆盖新范围。DPI 刚全量加载后跳过与之重合的聚合轮询，后续定时刷新和手动刷新照常执行。
   - 诊断导出在途时禁止二次提交。导出结束按接口结果提示，面板已关闭时跳过写入。列表响应只更新原面板，按最后一次读取为准。
   - 护航页断连、切后台或切换详情时使旧读取失效。独立 JSON 健康页沿用主界面的桥接调用方式。迟到的初始查询不能覆盖更新的导出回执。

### 统计、计费和控制器的恢复边界

1. `hnc_watchdog` 的设备快照与 `hnc_httpd` 的只读视图共享在线时间窗。显式离线、地址冲突、超期、尚未启用的模拟设备不能据此重新认领流量。近期活动窗口为 90 秒，未来偏差最多 5 秒。`run/online_hours.jsonl` 用整批替换保存在线分钟。写入失败保留内存中的待写批次，突然断电时这部分仍可能丢失。
2. 热点总量来自 `HNC_STATS` 的累计计数。`./bin/iptables_manager.sh` 在同一把锁内读两族及 IPv6 的地址归属和结转记录。采样与归档使用 `run/stats_raw.lock.d`。统计 HTTP 接口在读取前后核对文件代次，按原始 MAC 作差，之后按已确认的别名合并。缺样、回卷和有效零值分别标记。历史保留窗为原始 48 小时、每日汇总 90 天。`data/.hnc-stats-logs` 的轮换只清理由本模块标识并复核的归档。
3. DPI 的按日增量优先读 `data/dpi_history`，仅当该日文件不存在时再查 `run`。`output.OpenHistorySnapshot` 在短读锁下固定已提交的长度，读取期间可追加下一批。当前日和计费月按本地日界切分，枚举 UTC 与本地日期并去重。配额与用量接口按设备比较防火墙累计和 DPI 下限，选择总量较大的一份，收发方向随同该份数据，不能相加或分别取大。
4. 数据故障不会抬高已确认的下限。正常扫描每 15 分钟刷新，故障时按分钟复核。旧版本缺下限字段、同周期已有超额回执且执行记录仍匹配时，可暂保留原约束。人工变更、明确解绑、清除与新周期独立判定。别名文件突然丢失且仍存在已合并的计费下限时，保留已确认来源，待合法表恢复后重算。
5. 卸载通知要与已发布配置、热点接口和代次一致。`limited_device_count` 表示已确认的策略数量，`last_quota_operation` 和 `last_quota_status` 描述最近一次执行。归还仍依赖保存的配额日志与当前值，不能凭计数归零认定已恢复。真实快路径可见性和省电效果需要设备上的流量与耗电对照。
6. 应用日表按本地日期保存，流量与活跃时长各自判断小时键。旧表的单个补零键仍可续记，同一表有多个指向同一小时的键时保留原件并报错。重启后读取已保存时长。若记录或别名不可确认，仅对同日、同一设备和应用已有执行证据的目标保留限制，界面继续显示待核实。跨日保存失败时仅暂存上一份未提交快照供重试。

7. `tzlocal.CivilDate` 只用于生成日期标签，`DayStart` 和 `DateStart` 取得本地日期实际开始时刻。当地午夜可能被跳过或重复。历史按时间戳筛选，连续 24 小时与一个自然日分别计算。旧账总量高于可拆分的来源时，接口以 `split_unavailable` 说明方向缺失。
8. `data/clock_hwm` 记录可信时间的高水位。墙钟允许范围为 1735689600 至 2145916800（UTC 秒），允许回拨 600 秒。看门狗只读，HTTP 服务与 `./bin/hnc_clock.sh` 使用同一数据目录的非阻塞独占锁。跨过本地日界后，首次确认时间可信即尝试写入高水位。同一日内按 300 秒间隔推进，写入后核对结果。脚本缺少锁工具时保留高水位，由 HTTP 负责推进。无法读取、链接、非普通文件或超过 64 字节的记录暂停依赖它的记账。
9. 仅格式损坏的普通短文件或确实落后水位时，HTTP 服务在确认系统自动对时且开机已满 10 分钟后尝试重置。未能确认自动对时时，要在同一进程持续观察同一份异常水位满 6 小时。越界墙钟不得用于重置。读回成功才报告恢复。任务失败后保留证据，`run/clock_state.json` 分列可信状态、可读性和待写状态。
10. 长期离线规则清理沿用六小时维护周期。主循环只在热点活动时启动一个可取消任务，不等待清理脚本，也不借用后台任务更新主循环心跳。脚本退出成功、热点状态未变且日期标记读回成功后，当天才停止重复执行。锁忙、暂时失败及超时按 5 分钟、30 分钟延后再试，仍失败则等下个维护周期。配置或依赖错误直接等下个维护周期。
11. `/api/dpi_state`、聚合接口与自检共用采集证据判定。启动能力、当前采集和硬件转发风险分别显示。短期转发提示按启动标识、接口代次和剩余采样寿命判断，重新读取不会刷新采样时刻。详见 [统计与应用接口](docs/API.md#4-统计)。
12. AF_PACKET 过滤器截短载荷时，解析边界以实际捕获长度为准，样本计量使用校验后的 IP 长度。推断事件可贡献次数和字节，高置信度至少需要 5 次已验证命中。DPI 仍受采集范围和卸载影响。
13. DPI 写入连续失败时保留首个失败批次，按原采样时间追加后续增量。重试队列以 8192 行为界，首批超出时仍整批保留。按 UTC 文件依次提交，成功的前缀不再重写。单份 `stats.pending` 上限 10 MiB，跨页时先处理已发布的整行。缓存耗尽后不能精确分时，进程退出会丢失尚未持久化的内存样本。缺少双向计数的历史行不能证明零用量，单向省略零值的旧记录仍可用。
14. 计量时区以进程载入的本地时区为准。日和月同时记录日期标签与实际起点，换区后不能把旧窗口的全部累计当作新用量。跨日回拨先核对时钟高水位。已采用的结算配置损坏、历史记录缺失计数或设备时间异常时，不能据此清空原有账本或解除已确认的超额限制。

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
│   ├── shm_vector.bin                  # 16384B seqcount_latch 双槽共享内存 (v4, 含会话、接口及 HostFlows)
│   ├── dpi_state.json                  # DPI 实时快照与共享内存回退源
│   ├── httpd.pid / dpid.pid / dpid.child.pid / watchdog.pid / hotspotd.pid / dpid_guard.pid
│   ├── hotspotd.sock                   # hotspotd 本地 UNIX 控制套接字 (0600)
│   ├── local_admin.secret              # 本机免密管理凭据 (0600)
│   └── capabilities.json / iface_detect.json / root_env.json / offload_guard.json
└── logs/                               # 轮转运行日志 (service.log / httpd.log / dpid.log / watchdog.log / tc.log)
```

## 七、构建与质量门禁闭环

每次代码、规则或文档变更进入 `.github/workflows/build.yml` 时，均须通过全套自动化门禁：

1. **版本与语法**。标签推送或手动发版时校验标签与 `module.prop` 的 `version` 一致。Shell 语法检查跳过 `.github` 和以 `third_party` 开头的目录。Android 脚本用 `sh -n` 检查，指定的宿主 Bash 脚本用 `bash -n` 检查。前端脚本和 HTML 内联脚本用 `node --check` 检查。另执行 `sh ./bin/version_consistency_check.sh`、`sh ./bin/pitfall_lint.sh` 和 `sh ./bin/ci_preflight.sh`，检查源码与文档中的 Emoji 和现有 ARM64 ELF 文件的 16 KiB 页对齐。
2. **测试与交叉编译**。宿主运行 `daemon/hnc_httpd` 与 `src/dpid` 的 `go vet ./...` 和 `go test ./...`。在独立的网络和进程命名空间中运行 `sh ./test/run_all.sh`、Python 事务测试和 WebUI 与 Go 联动测试。页面动作和路径分别对照 Go 动作分派和实际路由表。
   `bash ./tools/check_armv7_tests.sh` 对两个模块执行 Linux ARMv7 与 Android ARMv7 的 `go vet`。它在 Android 目标下枚举含测试的包，逐包交叉编译，核对 32 位 ARM ELF 和包名清单。宿主不执行这些目标程序。
3. **双架构全组件现编与成品包纯净度核验**：每次 CI 从源码全新编译 `arm64-v8a` 与 `armeabi-v7a` 全套 6 大核心组件及全部辅助二进制/DEX，打包前执行 `sh ./bin/inject_version_to_docs.sh` 注入版本占位符并用 `HNC_RELEASE_CHECK=1 sh ./bin/version_consistency_check.sh` 复核，在打包前以默认 HTTP 首屏 700 KB 为门槛压缩经典脚本，最后对双架构刷机包分别运行 `sh ./bin/artifact_sanity_check.sh` 强制校验全套编译产物齐全、字节级路由标记、架构纯净度并拦截 `fake_api.js` / `tools/` 混入刷机包。

源码另附[离线链路验收](tools/netns/README.md)。它在独立网络、用户、挂载和进程空间中启动 Linux 版实际进程，使用真实邻居与内核队列。运行记录与 Android 双架构构建、真机安装和无线性能分别判定。

## 模块更新通道

更新入口位于 WebUI 设置页。手动检查通过已鉴权的 `/api/module_update` 读取两个固定 GitHub 源，限制响应体大小和请求超时，检查版本名称与版本码匹配，拒绝重复字段和重定向。当前安装版本取自本次响应的服务端。HTTP 只读检查与管理器订阅分开，用户主动切换订阅时由本机桥接调用 `./bin/hnc_update_channel.sh`。升级安装按模块 ID、架构和旧的官方地址判断是否保留 Dev 订阅。通道指针与发布顺序见 [API 文档](docs/API.md)。
