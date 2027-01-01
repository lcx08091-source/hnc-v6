# HNC 兼容性矩阵与实测边界说明

**当前版本**: v6.5.0-rc.3 · Dev 候选版 · 2027-01-01

本轮以 Linux 隔离网络验证实际转发与双栈按量控制，用离线时钟重放账期、断档和重启，用 Chromium 与 Android 10 模拟器检查部分 WebUI 行为。未在 Android Root 真机验收。见[本次验证与退回说明](docs/v6.5/08-rc3.md)和[上一版记录](docs/v6.5/07-rc2-gate.md)。

## v6.5.0-rc.3 使用边界

- 对已有 IPv4 归属的设备分别计量 IPv4、IPv6。没有可信 IPv4 归属时，现有设备视图若仍能核实 IPv6 地址，会提示计量缺口。仅出现过 NDP 邻居的设备可能没有独立设备行。
- 系统自带的 awk 可能不支持正则区间。采样与归档两端都已改用兼容写法。Android 10 模拟器的系统命令回放覆盖了设备归属和跨闰日读数，其他版本和厂商命令仍需核对。
- 个别旧版 Toybox 解析秒数时会返回成功，却给出错误的本地日期。RC3 用同一秒数核对日期，必要时改用另一种命令格式。两种格式都无法核实时，非 UTC 归档保留原件并报错。已在隔离环境用 Android 9 的 ARM64 Toybox 和合成时间复验，尚需核对各厂商的时间服务。
- 切换时区后同一日期可能再次出现。已封账段会保留，不能按新时区精确还原的小时与日窗口会提示记录不全。双卡按可确认的在位槽位对账，系统和运营商统计口径可能不同。
- 自动回退后再覆盖安装老版本，有可能丢失回退记录。支持硬链接且保存了匹配凭据时，可以在下一次升级前重新采集配置。请另存最新配置，避免再次退回后仍沿用旧设置。
- 退回前保存匹配版本的配置与重要账单。旧版缺少新增的移交、复位与待补证据，跨版本的用量可能无法完整复原。保留原包并核对运行版本。

- 设备能力来自当前热点对应的探测。热点未就绪、探测超时或接口已变时，请先确认热点再重测。支持仅说明本机具备该功能的基础条件。
- 全局限速与设备上限同时存在时，实收受两者共同约束。启用上行总控需要 IFB 排队。仅支持 police 的设备可以做单机上行限速。USB、蓝牙和以太网状态不代表 Wi-Fi 规则覆盖这些接口。
- 设备限速核验依赖可关联到当前接口、设备和策略的内核证据。首次读数、设备离线、无 IFB、计数不可用或已过期时，页面分别显示可确认的范围。两次核验的增量只能说明流量经过了对应队列。
- 兼容档与精确档决定双向突发量。自定义比例仍只校准设备下行。改档在下次应用相应策略时生效。仅支持入口丢弃限速的机型不能据此获得上行排队功能。
- 页面速率依赖有效的设备计数、界面活动记录与地址归属。打开页面后可能需要两个采样周期才能看到变化。硬件卸载和系统读取限制会使计数不完整。
- 正常停服为已启动的后台 IPv6 同步预留最多一秒收尾。整机掉电、强制结束 HTTP 服务或同步超时可能需要按既有锁归属和宽限协议恢复。
- QUIC 计数只涵盖当前热点采集已识别的握手事件，可能重复，不能推算所有 UDP 443 流量。切换热点或重新绑定后重新累计。
- 浏览器验收覆盖窄屏、横屏、双栏和键盘遮挡。不同 Android WebView、输入法、安全区和 GPU 仍需在相应手机上复测。硬件共享加速可能影响计数与排队，建议同时核对客户端实收。

### RC3 的共享内存兼容性

修订后的 `hnc_dpid` 与 `hnc_httpd` 采用 v4 帧。升级和降级时应成套切换进程。旧帧由写端重新初始化，尚未拿到有效快照时部分实时指标会暂时缺失。`run/shm_vector.bin` 属于运行态数据，恢复配置时无需复制。ARMv7 原子访问、实际 16 KiB 内存页设备和跨版本热切换仍需真机复测。

## 本机蜂窝网络

| 环境 | 可试用范围 | 条件和限制 |
|---|---|---|
| Android 10、11 | 核对默认数据卡首选制式，打开系统设置 | 无按卡写入，首选模式不能证明当前驻留 |
| Android 12 至 17 | 核对单卡或双卡，按槽暂停或允许 5G | 需取得 USER 偏好、确认卡槽归属和空闲通话状态。活动卡与默认卡可以不同。仅允许 5G 的卡不能关闭唯一制式 |
| 高通 QRTR + QMI | LTE、NR SA、NR NSA 频段子集，LTE 频点与 PCI 组合，NR SSB 频点及可选 PCI | 核对 Android 卡槽、UIM 会话及可用的 DDS 证据。各能力独立判定。映射冲突或缺少关键原值时不提供相应操作。NR 仅有回执时禁用手填，只允许下方受限试用 |
| 高通当前小区 | Android 12 至 17，LTE 频点加 PCI、NR 单频点或频点加 PCI | 仅上网卡。需要定位权限、数据连接、可核对的制式和服务参数。仅有回执的 NR 需单独确认，试用不可延长，撤销只收到回执时保留未确认提醒 |
| 高通本次频段 | 可选的单次读取，显示本卡的 4G / 5G 频段号 | 需系统定位和权限。可能包含辅助载波，不判断主载波、SA 或 NSA。失败仍可手动选频段。不会扫描或自动填入参数 |
| Android 系统选网 | 可恢复的频段或信道范围 | 包括可能支持此接口的天玑设备。需要读回可还原的原表，空表、拒读或单行超过 8 个频段时不可用。高通另检查制式缺行和 2G DCS1800 回写风险。不提供 PCI 或独立 SA / NSA，不保证基带强制驻留 |
| 邻区、单次搜索 | 用户按需测量 | Android 11 起按系统能力使用，需定位与权限，允许空结果或部分结果。按卡偏好和选网核对不请求定位 |

仅限已授权的手机本机。默认不会试切。试用可能断网，先解除共享和远程连接依赖。系统可拒绝设置或异步覆盖。仅以手机回读确认设置，实际驻留还受运营商和信号影响。本版安装包还未在高通或天玑零售机上验收，不能按品牌或 Android 版本推断支持。不会修改 SELinux、原始 NV 或占用 AT 串口。

GT7 Pro 的独立脚本在一台设备上读回过 LTE、SA、NSA 频段及 LTE 频点加 PCI 目标，且两次核对原配置一致。5G 单频点及频点加 PCI 的目标读回也相符，但撤销后只有回执。其 4G、5G 系统选网表均有超宽行，未试写 4G 单频点。其他设备按运行时读数分别判断，不套用该机结果。

## v6.3.0 热点策略复测要点

- 用两台客户端同时收发 IPv4 与 IPv6，分别测 IFB 和仅有 ingress police 的内核。核对稳定时段的双栈合计、另一台设备的上限和撤销后的恢复。记录 tc 版本、是否支持按索引引用 police 动作、规则命中与硬件转发迹象。
- 热点稳定后再接入，随后断开、换址、转租旧地址、重启热点。检查上行类和原地址归属。多下游同时生效时，逐口核对清除弱网后不再有原延迟或丢包，原有限速与可用的 SQM 保持生效。
- 暂停采样再恢复，核对缺数未变成实际零值。跨日写失败后按原采样时间查账。跨时区测试应核对各常驻进程实际采用的时区，切换后重启模块再查日、月用量及封锁状态。内存中的未提交增量无法保证跨崩溃恢复。
- 在 KernelSU、SukiSU 等实际管理器中核对脚本进程识别、停启和覆盖升级。检查 WebView 后台恢复、护航页重连、独立诊断页刷新及导出。通用内核的虚拟网卡试验无法验证厂商卸载、系统休眠或管理器桥接行为。

## 沿用的 v6.2.0 真机检查

- **运行中停用 DPI**　通过现有进程重绑后，关闭状态应保持可核对。观察至少 4 分钟，期间不能出现新采集事件。重新开启后核对会话和设备归属。此项与整机待机功耗分开验证。

- **空闲恢复** 热点无人在线超过两分钟后，接入一台终端并产生少量可识别的自有测试流量。核对设备在线、活动状态改变、首次统计和界面更新时间。再让终端离开，确认空闲状态不增加周期写入。

- **热点应用分类** 热点重开和 DHCP 换设备后检查旧标记撤销和新分类恢复。若 Shell 无法用 `flock` 核实持锁状态，且 SELinux 阻止读取进程的 `fdinfo`，动态分类将保持停用。分别核对手工 IP 纠正和设备级队列。

- **离线与清理** 确认筛选范围，分别验证重连、设备表刷新失败、手动名称保留和第三方队列保护。新版页面使用独立动作名，旧客户端缺少快照确认时需重新打开页面。禁用自动保留期清理不影响用户主动确认的单设备撤销。

- **上游路由兜底** 当 BPF 与主动路由探测都失败时，`hotspotd` 从 `/proc/net/route` 的 UP 默认路由中排除已知下游、VPN 和隧道接口（含 `ppp*`），再按最低 metric 选择上游。没有候选接口或多个接口并列最低时保持不确定，不依据缓存向旧接口写入新配额。仍需在多卡切换和策略路由机型真机验证。
- **网络控制** 在真实客户端分别测下行、上行、双向、清零与补挂。根 HTB、IFB、ingress policing、netem、低延迟队列和快速路径的可用性以当前接口、内核和 ROM 的探测与读回为准。仅下行成功不能证明上行。热切换后重新核对接口代次与流量，避免沿用旧热点的能力结论。
- **页面入口** 管理器按原顺序读取本地脚本。浏览器端在打开设置时请求设置面板。分别验证保存上次页面、断线重试、前后台切换和资源缓存更新。
- **双 Wi-Fi 下游** 只纳入当前会话中能确认角色、接口代次和队列归属的额外下游。用 `tools/netns/run.sh 新目录 multiport` 检查新接入的副接口，再在真机复验双向实收和字节归属。此模式没有覆盖厂商硬件加速、USB、蓝牙或副接口的独立 DPI 采集。
- **多设备与账单** 检查多下游共存、IPv6 地址轮换、MAC 合并后拆分、跨日与计费日。仅单栈可用时核实统计范围，抓包不可见时核对诊断。损坏的历史不应触发新的配额封锁。跨日读数失败时，带 `stats_cached: true` 的旧累计不能证明新日用量。跨日重发时用 `stats_at_ms` 确认计数所属周期。旧版设备表缺少这两个字段时仍按原有时间信息判断。
- **升级和恢复** 先保留可回退的旧包与私有配置。验证 32 位和 64 位用户空间、SELinux、开机路径、升级中断、暂停保持、恢复后重放及卸载。不要在未验证的机型上把用户备份交给日志轮换清理。
- **真我 Neo7 Turbo（天玑 9400e）** 的 [掉电反馈 #11](https://github.com/lcx08091-source/hnc-v6/issues/11) 缺少同机对照。联发科机型的 HNAT、PPE 或 MDDP 节点、ROM 策略、信号与热点负载都可能影响结果。已模拟节点不可读、原值不明、写入无效、恢复失败与零客户端场景。尚无该机型的耗电实测结果。
- **KernelSU Next** 的 [桥接反馈 #12](https://github.com/lcx08091-source/hnc-v6/issues/12) 可用仅返回末行的模拟桥接复现。已覆盖单参和多参调用、回调超时与写请求不重放。仍需结合具体管理器和 Android WebView 版本验证。
  对应的 [KernelSU Next 478394a6 接口](https://github.com/KernelSU-Next/KernelSU-Next/blob/478394a6/manager/app/src/main/java/com/rifsxd/ksunext/ui/webui/WebViewInterface.kt#L43-L95) 将单参数执行交给 `fastCmd`，回调形式则拼接各行输出。HNC 先用两行只读输出探测，避免将单行 HTTP 状态标记当作完整响应。
- **限速与弱网** 设备级 HTB 限速可以搭配叶子 netem 队列。若该设备的应用限速或应用 QoS 已占用同一队列位置，系统会提示冲突。短时锁竞争可重试，持续占用时明确报告繁忙。缺少正态分布表时会使用内建均匀分布，抖动分布会有差异。实际效果取决于内核的 `sch_netem` 及设备驱动，尚无证据把问题归因于某个 ROM 的权限。
- **暂停与恢复** 仅限本机管理器桥接或 root 终端。在 Android 上还需验证系统命令权限、开机保持暂停、共享队列清理及恢复后重新接入。更新前没有保存的调优原值无法追溯。 自动重启遇到 TC 或双栈防火墙清理/读回失败时不会再启动服务；归还卸载失败且持有 IPC 凭据时保留热点服务端供重试；需排除错误后重试清理，真机上的恢复时序仍待验证。
- **手动检查更新** 支持稳定版和 Dev 通道。Dev 包含预发布版，没有更新的预发布版时跟随稳定版。检查结果取决于设备能否访问更新源，请根据设备架构选择安装包。

## 一、此前版本的基准真机实测（Tier 1）

### 1.1 基准测试环境

| 维度 | 实测配置详情 |
|---|---|
| 机型与 SoC | realme GT 7 Pro (`RMX5010`) · 高通骁龙 8 至尊版 (`SM8750`) |
| 系统与内核 | ColorOS 16 (Android 16) · Linux `6.6.x` GKI (`arm64-v8a`, `16KB` 页对齐兼容) |
| Root 与挂载环境 | SukiSU Ultra (`magic_mount_rs`, `umount=false`) + SuSFS |
| 热点与蜂窝接口 | Wi-Fi 热点口 `wlan2`（及双频桥接态）· 蜂窝上游 `rmnet_dataN`（双物理 Nano-SIM 卡槽） |

### 1.2 已在该基准真机逐项跑透并闭环的兼容能力

1. **C 原生守护启动器绕过 `CLONE_VFORK EPERM` 与看门狗身份核验防误杀**：
   - ColorOS 16 + SukiSU 内核钩子会拦截 Go runtime 的 `clone(CLONE_VM | CLONE_VFORK)` 并固定返回 `EPERM`。
   - `./service.sh` 启动期通过 `bin/fork_probe` 自动实测，由 C11 编写的 `bin/hnc_launcher` 使用不带 `CLONE_VM` 的 Bionic `fork() + execv()` 稳定拉起并按指数退避守护 `hnc_dpid`；`hnc_watchdog` 巡检与重启前同步核验 `/proc/<pid>/cmdline`（回退 `comm`），彻底杜绝系统 PID 复用导致误杀系统进程。
2. **`/system/bin` 间歇卸载耐受与 `/data` 备份工具链垫片**：
   - 针对运行期挂载命名空间切换或间歇卸载，高频流控与邻居感知优先走纯 Go 原生 `AF_NETLINK` 直连与 `/proc`、`/sys` 直读；外部命令调用统一经 `./bin/hnc_env.sh` 的 `/data` 备份工具链垫片解析，并配 `Setpgid` 独立进程组 2 秒硬超时连根清理与连续超时熔断保护。
3. **缺省无 `sch_cake` / `sch_fq_codel` 内核的自动无感降级**：
   - 基准 GKI 6.6 内核未编译 `sch_cake` 与 `sch_fq_codel`。`./bin/capability_probe.sh` 与原生 RTNetlink 引擎实测探测后，自动按五级叶子队列回退链降级至可用调度器（直至按限速值动态缩放队列深度的 `pfifo(16..256)` 配合 `HTB` 令牌桶）；无 `ifb` 模块时上行限速自动切换至双栈 `clsact` / `ingress police`。
4. **高通热点硬件加速（`tether_limit_map` / IPA 快路径）截流检测、跨重启持久化还原与 L3 `eBPF clsact` 四态正交展示**：
   - 开启系统级热点硬件加速时，Android `tether_limit_map` / `tether_downstream4_map` / `tether_downstream6_map` 与高通 IPA 快路径会旁路软件 `tc` 队列。
   - 已实测验证两套闭环方案：一是 `hotspotd` 与 `./bin/hnc_offload_guard.sh` 在受控策略（含限速、黑名单、域名/连接封锁、加密 DNS 管控）活跃时 `T+0` 置位压制并动态驱逐加速表项，同时将用户原始 `tether_offload_disabled` 值持久化备份于 `data/`（跨正常重启与模块卸载均能精准无损还原，绝不锁死系统开关），并在 `/api/dataplane_verify` 中交叉对比真实转发流量与 HTB 命中字节计算截流比例；二是当固件锁死 IPA 硬旁路时，WebUI 自检卡片直接给出前往「系统设置 -> 连接与共享 -> 个人热点」关闭热点硬件加速的明确指引；同时将内核 L3 `eBPF clsact` 软件流控快径与系统热点硬件加速拆分为清晰的四态独立展示（已关闭 / 模块已压制 / 待机未激活 / 固件硬旁路），杜绝状态混同误报。
5. **原生 `dumpsys isub` 双卡物理槽位、5G-A 多载波与 Wi-Fi 7 MLO 精准判定、信号陈旧样本淘汰与 `BOOTCLASSPATH` 环境保护**：
   - 摒弃易将历史换卡自增 `subId`（如 `subId=9`）误判为新卡或渲染出「第 3 张未知卡」的旧逻辑，实测打通原生 C++ Binder 服务 `dumpsys isub` + `dumpsys telephony.registry` 权威链路，在流量账单与实时信号诊断双路径统一过滤 `INVALID_SUBSCRIPTION_ID`（`2147483647`）、未注册邻区 `mCellInfo` 干扰、`pid>=2` 软 SIM 与 `v4-` CLAT 转换口前缀，严格按在位物理卡槽 `simSlotIndex`（`0` 为卡 1，`1` 为卡 2）映射并锁定当前上网卡的真实 5G SA / 5G-A 多载波带宽（含 `mCellBandwidths`）与 Wi-Fi 7 MLO 多链路高速主频段，保留真实 `0 dB` 临界 SINR 读数并自动淘汰过期历史信号样本（杜绝隔天 27 小时旧样本触发假「强干扰」告警）。
   - 所有需经 `app_process` 执行的系统命令（`content`、`settings`、`cmd`、`am`）均完整保留宿主 `BOOTCLASSPATH`、`SYSTEMSERVERCLASSPATH` 与 `ANDROID_*` 环境变量，根除空环境导致的静默空输出。
6. **`32MB tmpfs` 瞬态内存盘与持久化目录物理隔离**：
   - 实测验证 `/data/local/hnc/run` 挂载 `32MB tmpfs` 零闪存磨损运行，跨月 SIM 流量账单与本机真值自训练样本已全量迁入持久化 `/data/local/hnc/data/stats/` 与 `/data/local/hnc/data/self_studio/`，配齐硬配额轮转与原子写失败即删 `.tmp` 孤儿清理。
7. **ColorOS 16 / Kernel 6.6 GKI 本机 `netd_shared` BPF 只读流量感知与 Android 14+ 多维功耗归因**：
   - 实测以 `BPF_F_RDONLY` 只读方式打开 `/sys/fs/bpf/netd_shared/map_netd_app_uid_stats_map`（`4B` UID Key）与 `map_netd_uid_counterset_map`，实现按需 8 秒短租约的本机应用实时网速与前后台流量拆分；配合流式 `dumpsys batterystats --charged` 单飞解析，稳定提取 Android 16 多状态后台/息屏耗电（`mAh`）、Partial Wakelock 与射频唤醒排行。
8. **电池温度伪装模块（如 `fopbatt` `-10°C` 偏置）下的机身壳温防致盲校准**：
   - 针对刷入快充/性能模块（如 `fopbatt` 将 `/sys/class/power_supply/battery/temp` 人为偏置 `-10°C`）导致单电芯读数失真的场景，已实测通过 `/sys/class/thermal` 机身壳温传感器（`shell_*` / `skin*`）与电芯温度双源交叉校准识别偏置，自动切入真实机身壳温基准驱动 `ThermoCruise`，并在热点待机时保持零副作用只读实时刷新。
9. **Android 13~16 本机四档防火墙、代理虚拟网卡（`FlClash` 等）隐私审计去重、多用户分身保护与本机连接手术刀**：
   - 实测验证 `filter/OUTPUT` `HNC_SELF_UID` 四档策略（放行 / 仅禁明文 HTTP / 禁移动数据 / 全局禁网）、`HNC_SELF_DNS` 直连 `:53` 封堵及 `HNC_SCALPEL_HOST`（`SOCK_DESTROY` + 五元组秒断/冻结），通过 `./bin/self_firewall_sync.sh` 自动联动封禁 Android 13+ 伴生 `sdk_sandbox` UID（`uid + 10000`），将 `:8443`/`:8444` 管理端口豁免严格收紧至回环与本机局域网接口（阻断外网同号端口逃逸），并按 `appId = uid % 100000` 覆盖多用户与应用双开分身防自锁门禁。
   - 实测验证双域隐私安检自动过滤 Android 系统隐私占位假网卡地址 `02:00:00:00:00:00` 与短业务会话号 `sid` 误报，开启 `FlClash` 等 `tun+` 本机代理虚拟网卡时自动旁路隧道回流重抓以消除三重重复告警，并保留 `TIME_WAIT` 收尾连接的真实应用归属而不误归入系统 `UID 0`。

## 二、已按 AOSP / 内核源码实现防御护栏、待对应机型实机反馈验证（Tier 2 防御适配）

以下芯片平台、跨代 Android 版本、定制 ROM 与特殊硬件拓扑已依据 AOSP 源码、内核公开接口与离线夹具单元测试编写了非破坏性防御护栏（所有 `sysfs` / `procfs` / `bpffs` / 命令调用均严格校验存在性与返回码，失败即安全退避），但**尚未在所有跨代机型上逐台跑完完整长稳测试，欢迎持有对应机型的用户反馈诊断日志**：

| 适配领域 | 目标平台 / 场景示例 | 已落地的代码防御护栏 | 待实机核验重点 |
|---|---|---|---|
| **`netd_shared` BPF Map Schema 跨代兼容** | Android 12 ~ 16 不同 GKI 分支与厂商定制内核 | 同时适配新一代 `map_netd_app_uid_stats_map`（`4B` `uint32 uid` Key）与旧版 Android 12 / 分支内核的 `map_netd_stats_map_A` / `map_netd_stats_map_B`（`16B` `{uid, tag, cntSet, ifaceIndex}` 复合 Key 聚合）；全程强制 `BPF_F_RDONLY` 只读打开，若无权限、未挂载 `bpffs` 或键值尺寸异构，自动无感降级至 `dumpsys netstats --uid` 并如实标注实时速率受限原因 | Android 12 / 13 早期非 GKI 定制内核中 `netd_shared` Map 路径命名与 SELinux 只读访问边界 |
| **`batterystats` 跨版本功耗拆分与回退** | Android 14 ~ 16 多状态模型 vs Android 9 ~ 13 传统模型 | 流式解析器在 Android 14+ 提取前台、后台与息屏分项 `mAh`；在仅输出合并总 `Estimated power use` 的 Android 9 ~ 13 上严格执行诚实回退，仅展示真实总 `mAh` 及精确 Wakelock / Alarm / 射频唤醒计数，绝不按流量比例伪造后台 `mAh` | 各厂商定制 ROM 对 `dumpsys batterystats --charged` 功耗字段的裁剪或格式扩展 |
| **电池低温伪装与异构壳温交叉校准** | 刷入 `fopbatt` 等 `-10°C` 电池温度偏置模块机型、双电芯串联机型 | `ThermoCruise` 自动归一化毫摄氏度、十分之一度与摄氏度三量纲并熔断越出 `[-20°C, 100°C]` 的离群读数；同步扫描 `shell_front`/`shell_frame`/`shell_back`/`skin*` 等机身壳温节点交叉比对，电芯被模块人为拉低时自动由壳温接管防致盲，无壳温节点机型安全回退电芯温度 | 不同品牌机型（小米 / vivo / 三星 / Pixel）机身表皮 `thermal_zone` `type` 命名覆盖度 |
| **Android 13+ SDK Sandbox UID 协同管控** | Android 13 ~ 16（含多用户 / 应用分身 `userId * 100000`）及 Android 9 ~ 12 回退 | 对常规应用 UID（`appId` 位于 `10000..19999`）自动推导同用户伴生沙盒 UID（`uid + 10000`，即 `appId` `20000..29999`）同步施加 `HNC_SELF_UID` 四档规则，封堵广告 SDK 借独立沙盒进程逃逸禁网；Android 12 及以下无该沙盒进程，规则保持幂等无副作用 | 多开分身环境下宿主 ROM 自定义双开用户区间（如 `999` 用户）与沙盒 UID 的映射一致性 |
| **联发科天玑硬件加速** | 天玑 8000 / 9000 系列 (`ccmniN` 上游、`ap0` 热点口) | `./bin/hnc_mtk_hwnat.sh` 与 `./bin/hnc_offload_guard.sh` 按需探测 `/proc/hnat`、`/sys/kernel/debug/hnat`、`mtk_ppe` 与 `mddp` 节点；仅对已识别且原值可读取的开关进行写入和回读，恢复失败时保留待恢复记录，高通机型跳过该路径 | 不同厂商天玑内核下 `mddp` / `hnat` 开关节点的实际权限与命名差异 |
| **三星 / 谷歌 / 展锐平台** | Samsung Exynos (`DIT`, `swlan0`)、Google Pixel Tensor (`wlan1`/`ap0`/`gti*`)、紫光展锐 (`seth_lteN`/`sipa_ethN`) | `./bin/hnc_iface.sh` 与 `iface_patterns.go` 同步维护多芯片蜂窝口与 AP 接口匹配表；Exynos `DIT` 状态仅在对应节点存在时执行探测与压制 | Exynos `DIT` 旁路压制深度、Pixel 新一代 `gti*` 热点桥接计数及展锐网卡命名完整性 |
| **小米 MIUI / 澎湃 OS 规则共存** | 小米 / 红米 MIUI 14+、HyperOS 1/2 | 防火墙与 `tc` 操作严格限定在 `HNC_*` 独立子链与归属标记内，绝不清空系统 `miui_net_*` 规则；`hnc_watchdog` 巡检发现外部守护清理挂载钩子时自动幂等补挂 | `miui_netd` 在省电模式切换或网络重连时是否周期冲刷 `mangle` 高位 `CONNMARK` |
| **单芯片同名 `wlan0` 热点门控** | 部分老旧或入门单路 Wi-Fi 芯片机型（开热点自动断开 Wi-Fi，复用 `wlan0` 做 AP） | `./bin/hnc_iface.sh` 仅在 `dumpsys tethering` 或 `softap` 权威源明确报告且无默认路由时标记 `wlan0_ap: true`，守护层保留严格安全门控防止向正在充当本机上游 STA 的 `wlan0` 误挂限速 | 单接口 `wlan0` AP 机型在开关热点瞬间的状态切换时序与防自锁边界 |
| **多 Root 框架与跨端浏览器** | KernelSU / KernelSU-Next / APatch (`SuperKey`) / Magisk 26+ / 32 位 `armeabi-v7a` Magisk | `./bin/hnc_compat.sh` 自动识别四大 Root 框架与各自 `busybox`；`./action.sh` 与 `./bin/pair_gen.sh` 支持免输配对进入；CSS 补齐 Chromium 83–110 回退，TLS 证书有效期 `<=397` 天兼容 iOS Safari | 不同 APatch 版本 WebView 桥接差异及老旧 32 位 ARMv7 机型的内核 Netlink 特性裁剪情况 |

## 三、明确不支持或受宿主内核硬限制的场景（Tier 3 硬边界）

遇到以下宿主环境硬限制时，HNC 无法绕过物理与内核边界，界面与 API 将如实展示不支持原因：

1. **无 Root 权限设备（含纯 ADB / Shizuku 环境）**：
   - **不支持**。HNC 依赖 `CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_BPF` 与 `/data/adb/modules` 系统级挂载，未获取完整 Root 权限（KernelSU / SukiSU / APatch / Magisk）的设备无法运行。
2. **宿主内核彻底裁除 `CONFIG_NET_SCH_HTB`（`tc_htb: false`）**：
   - 当极少数深度精简内核连基础 `HTB` 队列调度器都未编译时，分级带宽限速、单应用限速、`VectorExpress` 与 `RootShaperArbiter` 全局整形均**无法生效**（返回 `supported: false`）。此时 HNC 仅保留在线设备发现、流量统计、DPI 应用识别以及基于 `iptables/ip6tables` 的设备拉黑与域名/连接阻断能力。
3. **宿主内核禁用 `AF_PACKET` 或硬拦截原始抓包套接字**：
   - 若内核未开启 `CONFIG_PACKET` 或被安全模块阻止打开抓包套接字，`hnc_dpid` 将如实报告 `mode: "blind"` 与具体 `blind_reason`。DPI 应用级识别与 `LeakGuard` 明文检测停用，但基于 IP/MAC 的设备发现与上下行总带宽限速不受影响。
4. **内核缺失部分可选子模块时的局部能力边界**：
   - 缺失 `CONFIG_IFB` 或 `act_mirred`：无法构建 `ifb0` 上行二级 HTB 树，自动回退为双栈 `ingress police` 单级上行限速（不支持上行多级子类借用带宽）。
   - 缺失 `clsact` 或 eBPF 加载受限：无法启用 Tier-A（`clsact eBPF`），自动运行于 Tier-B（原生 Netlink HTB）或 Tier-C（批量管道模式）。
   - 缺失 Netfilter `xt_string` 模块：`./bin/connblock_sync.sh` 首次探测后缓存状态，基于报文特征串的辅助连接阻断跳过，仅保留 IP/端口与 DNS 级阻断。
5. **非 Wi-Fi 共享方式（USB / 蓝牙 / 以太网共享）**：
   - USB 网络共享（`rndis0`/`usb0`/`ncm0`）、蓝牙共享（`bt-pan`）与以太网共享仅在状态栏与 `/api/live` 中作为连接态势展示，**设备限速、战术舱调度与阻断规则仅作用于 Wi-Fi 热点接口**。
6. **Android 10 及以下系统的命令行自动开热点**：
   - Android 10 及更早版本系统无 `cmd wifi start-softap` 接口，定时热点与开机自动开热点无法通过命令行拉起，需用户在系统设置中手动开启热点（开启后限速与识别功能正常）。
7. **架构包混刷拦截**：
   - 64 位设备必须刷入 `HNC-*-arm64.zip`，纯 32 位 ARMv7 系统必须刷入 `HNC-*-armv7.zip`。刷错架构包时 `./customize.sh` 会调用 `./bin/hnc_arch.sh` 当场提示并中止安装，防止写入无法执行的二进制文件。

## 四、如何查看本机兼容性与提交真机反馈

### 4.1 在 WebUI 内一键查看

打开 HNC 管理界面，进入 **「设置 -> 运行自检 / 兼容性能力」**：
- 可实时查看 `./bin/capability_probe.sh` 与守护进程实测得出的内核队列支持项（`HTB`、`fq_codel`、`ifb`、`clsact`、双栈 `iptables` 扩展等）、当前激活的数据面层级（Tier-A / Tier-B / Tier-C）、`fork_probe` 启动路径与硬件加速截流核验结果。

### 4.2 导出脱敏诊断包协助适配

若在未实测机型上遇到接口未识别、限速被硬件加速旁路或双卡显示异常，可在 WebUI 点击导出诊断包，或在终端以 Root 权限执行：

```sh
su -c 'sh /data/local/hnc/bin/diag/diag.sh' > /sdcard/hnc_diag.txt
```

该脚本会自动采集内核版本、SoC 与 Root 环境、`run/capabilities.json`、`run/iface_detect.json`、守护进程状态与关键日志尾部，并对设备 MAC、IP 等个人隐私信息做脱敏处理，便于快速定位跨机型兼容差异。
