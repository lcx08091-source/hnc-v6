# HNC 更新日志

> 格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) + [Semantic Versioning 2.0.0](https://semver.org/lang/zh-CN/).
>
> 版本号采用 `X.Y.Z`。正式版的 `versionCode` 末四位表示补丁号，例如 `v6.1.1` 对应 `6010001`。预发布版带 `-alpha.N`、`-beta.N` 或 `-rc.N` 后缀，末四位使用 `9101..9999` 保留区间。
>
> 每个版本下分类:
> - **Added** — 新功能
> - **Changed** — 现有功能变更
> - **Fixed** — bug 修复
> - **Deprecated** — 即将移除的功能(下个大版本会删)
> - **Removed** — 本版本删除的功能
> - **Internals** — 内部架构、可观测性、文档,不直接面向用户

---

## [6.2.0-rc.4] - 2026-12-14

Dev 通道候选，`versionCode=6019304`。稳定版保持 v6.1.1。Android Root 真机验收待完成。

### Fixed

- 修复旧设备刚重连或暂时没有 IP 时，可能把限速、弱网或黑名单自动转给新设备的问题。停止服务时会等待已启动的设备合并任务退出。
- 修复设备从扫描名单消失后，短期随机 MAC 邻居缓存可能一直等不到清理的问题。清理前复核热点、地址、内核活动时间和设备规则，归属有冲突时跳过。
- 修复低延迟或弱网切换失败后，新接口、已换归属的设备和应用子队列可能被继续改写的问题。老内核可用的简化参数和内建 FIFO 仍保留。
- 修复上传限速写入后读回暂时失败，可能把双向限速误存成仅下载的问题。进入恢复时会核对原配置与实际速率。
- 修复双栈设备刚限速时，IPv6 上行可能仍跑满带宽的问题。生效前分别读回热点下载和 IFB 上传的地址规则。重复操作、换址、撤销弱网或 SQM 后仍核对保留的限速。
- 修复部分设备首次使用弱网或低延迟时只控制了下载，以及关闭后没有恢复原排队方式的问题。健康体检会区分 IPv6 地址超限、部分恢复和正在等待重试。
- 修复热点切回纯 IPv4 后仍可能提示 IPv6 地址超限的问题。恢复时若只有部分地址生效，核对报告后只提示一次，不再重复报错。
- 设备换地址、同地址重连或热点网卡重建后，迟到的旧名称不会再写进当前设备和缓存。修复跨整秒过早查询、地址转让时重复显示流量以及旧 IPv6 记录混入新设备的问题。首次读取 DHCP 记录超时时，同一写者最多补读一次。
- 修复自动识别时新填的备注会被旧结果覆盖、设备离线后仍在查询和同一地址出现多个持有者时显示旧归属的问题。
- 热点重新有设备在线时，DPI 页面可能仍要等满原来的 30 秒才出现第一份统计。现在收到活动变化通知后，按活跃档提前采样。没有客户端时保留原来的 30 秒周期，活跃时保留 5 秒周期。重复通知不会反复写盘。
- 修复首次识别热点接口较慢时弱网和单设备低延迟设置过早超时的问题。队列持续占用时，优先提示稍后重试。普通查询和请求总时限保持不变。
- 首次建立双栈队列或删除最后一条策略时，弱网和设备低延迟现在可以使用这次请求的剩余时间。若上次只保存了编号，重试时会先核实归属并恢复打标。
- 首次设置中断、队列未清干净时，按设备登记恢复。恢复前阻止重复切换或用新限速覆盖待处理记录。旧版保存的有效限速仍可重试。
- 撤销限速、弱网和低延迟时，复核其他出口的应用是否仍使用同一编号。关闭低延迟时读不到设备队列或无法确认归属，会提示未完成。
- 首次为设备分配标记前，重新检查队列占用、接口和已有编号，避免把并发操作已分配的标记当成本次新建。
- 修复脚本兼容模式下设备编号已释放却因回执超时报错的问题。只有完整读回确认后才显示成功。若应用队列接管或写入结果不明，会保留待同步状态，避免误改其他设备。
- 兼容只返回汇总的旧接口。设备重连时，页面会采纳仍在读取的完整名单，避免清理确认或在线状态迟一轮更新。
- 修复慢设备和仅支持整秒休眠的环境中，等待设备锁或全局锁可能远超 5 秒的问题。回收失效锁后立即重试。全局锁等待设备操作结束时，如果读取失败或持有者变化，会停止并保留其他进程的锁。
- 修复并发恢复时旧进程干扰新锁，导致后续限速、弱网或 IPv6 同步暂时无法操作的问题。全局同步或热点开关登记时被中断，也能在确认原进程退出或超过写入宽限后恢复。
- 修复配置写入和锁回收进程先后退出时，下一次保存仍要额外等待、可能超时的问题。存活的写入进程继续受保护。
- 保留 RC3 的双向限速、弱网恢复和设备归属修复。内置规则仅同步版本标记。

### Upgrade

先备份旧包和配置，关闭热点，按架构安装并重启。可从 v6.1.1 或 RC1 至 RC3 升级。连续升级后自动回退可能恢复到首次升级前的版本。按[真机指南](https://github.com/lcx08091-source/hnc-v6/blob/v6.2.0-rc.4/docs/ANDROID-v6.2.0.md)检查实际运行版本、限速、配对与配置。

## [6.2.0-rc.3] - 2026-12-13

Dev 通道候选，`versionCode=6019303`。建议使用应用限速、热点统计和黑匣子的测试者升级。稳定版仍为 v6.1.1，Android Root 真机验收待完成。

### Fixed

- 修复部分 Android 工具无法读取多行上行规则记录、或把不同 IPv4 地址看作相同数字的问题。上行规则归属无法确认时停止删除并保留现场。
- 修复慢设备上弱网写入后等不到回执、地址换主后仍保留旧匹配的问题。读回时同时核对队列句柄和参数，失败后只在原接口和队列仍归 HNC 时尝试恢复。
- 修复配置中重复的键可能导致页面和控制器读取不同值的问题。应用调度配置不完整时，不再把空计划视为用户关闭了全部队列。
- 没有逐条观测时间的旧名单过期后，停止依赖它来判断设备在线和累计在线时间。模拟来源和重复字段不能触发真实限速。
- 清理离线限速时为每台预留完整执行时间。剩余时间不足会停止，超时后只回读，不会再次发送撤销请求。
- 热点切换、采集进程异常退出或同一 IP 换设备后，停止沿用旧的应用归属。动态分类失效时保留手工 IP 规则和设备级限速，待新证据可用后再恢复。
- 避免连接表缺页、单条连接缺计数和迟到的结束事件导致流量重复统计。暂时无法核实的旧流量仍归原设备，按未识别记录。
- 护航在服务重启后重新核实旧队列。关闭热点或无人在线时，未成功归还的队列会有限次重试。过期或归属冲突的地址不再触发手动护航。
- 自动护航独立判断通话开始与结束。旧通话、离线设备和失效的流量分类不再让后台限速反复续期。前台时间线保留历史记录。
- 切换热点、重连或设备换址后，设备列表和时间线会撤下过时的连接、应用及判断依据。名单不可读时，护航页单独标出在线状态待刷新。
- 连接表缺少单方向计数、收到不完整的连接结束事件或发生系统校时，恢复时不再把旧累计值当成一轮新增。
- 黑匣子按拥堵方向和同一采样窗口内的流量判断主要应用。证据不足时不点名，避免把另一台设备的大上传归为下行拥堵原因。
- 修复旧页面重复读取同一快照后持续显示“采集中”的问题。地址、事件和包统计分别过期，页面保留历史，过期后不再展示为实时读数。切换前后台无需增加轮询。

### Upgrade

内置规则仅同步版本标记。先备份配置和原包，关闭热点，按架构安装并重启。也可从 RC1、RC2 升级。若连续安装多个候选，自动回退可能恢复首次升级前的正式版。手动恢复请按[真机指南](https://github.com/lcx08091-source/hnc-v6/blob/v6.2.0-rc.3/docs/ANDROID-v6.2.0.md)核对运行版本、配置和远程配对。

## [6.2.0-rc.2] - 2026-12-13

Dev 通道候选，`versionCode=6019302`。使用远程管理的 RC1 测试者建议升级。稳定版仍为 v6.1.1。Android Root 真机验收待完成。

### Fixed

- 修复部分 Root 环境下，IPv6 同步误用内置 `tc` 导致离线清理不完整的问题。读取失败时仍会保留恢复记录。
- 修复部分 Android 系统把 `ap-br0` 写成 `apbr0` 的问题。带连字符的热点名、弱网模板和诊断文件路径现在能原样保留。
- 单应用限速与上行限速降级时，邻居查询即使输出了部分地址，只要命令失败就不再据此更新策略，保留已有记录供重试。
- 修复 JSON 诊断导出失败时可能显示上次文件、同秒导出可能覆盖旧包的问题。现在先在私有目录收集，只在核对本次归档后返回文件路径。
- 修复已配对浏览器的会话撤销与校验时序问题。并发打开页面时合并重复校验，减少冷启动的重复计算。
- 区分暂时无法确认退出和撤销尚未持久保存。前者保留重试入口，后者提示重启风险。修复重试影响其他会话、迟到的 DNS 日志覆盖告警、关闭告警时无法进入配对页的问题。
- 修复 WebView 拒绝写入历史记录时，关闭弹窗可能误退页面的问题。
- 修复从候选版回退后再升级时，异常文件可能覆盖唯一回退副本的问题。已有正式版备份的设备继续保留该备份。

### 升级和回退

包含 RC1 的热点控制、统计和故障恢复改进。内置规则仅同步版本，不扩大 DPI 采集。备份配置与原安装包，关闭热点后按 ABI 安装并重启。若需回退，先撤销候选版运行时规则，按[真机指南](https://github.com/lcx08091-source/hnc-v6/blob/v6.2.0-rc.2/docs/ANDROID-v6.2.0.md)恢复原包和匹配配置。回退后请关闭不需要的远程管理，并再次核实已配对设备。

## [6.2.0-rc.1] - 2026-12-13

Dev 通道候选，`versionCode=6019301`。待 Android Root 真机验收。稳定版订阅保持 v6.1.1。

### Changed

- 设备限速、弱网与 SQM 分别核对上行、下行、接口和队列。页面区分目标、已下发、已核实、部分生效和待恢复。自定义下行校准继续限定在根 HTB 兼容路径。
- 后台按实际热点与设备活动安排巡检。历史统计区分零增量、尚无样本、部分记录和不可用。配额与月用量使用同一计费周期和同一份上下行来源。
- 浏览器按需加载设置面板。资源中断或超时可直接重试，管理器继续读取本地脚本。
- 保留液态玻璃界面。加载失败、后端重启和刷新时保护未保存编辑，撤回过期状态与误导性成功提示。
- 手动清理默认只将筛选中的无规则离线设备从当前页面隐藏，保留备注。勾选永久撤销时，最多处理四台已确认的简单规则。更新后请重新打开 WebUI，旧页面的无范围清理请求会被拒绝。

### Fixed

- 修复分析页预绘、恢复和 DPI 快捷入口重复读取数据的问题。旋转屏幕保留导出结果，切回账单后也能正确提示打包结果。
- 修复手动清理把在线设备当作离线、撤销失败仍删除配置的问题。自动清理核对接口、名单、应用和策略归属，重连、时钟异常或配置变更时保留原件。
- 修复关闭弱网后仍无法撤销简单限速的问题。关闭限速但保留非零目标的规则继续受保护。看门狗会分批清理中断后遗留且可确认归属的临时快照。
- 修复设备表重建、回执补发和同名热点接口重用时沿用旧观察的问题。页面区分最近看到设备的时间和规则记录时间。
- 修复跨时区结算、归档重试、统计告警和 DPI 重新绑定的状态误报。校验更新清单的版本码与重复字段。修复部分 Toybox 超时误报。
- 修复应用时长在重启后漏计、重复小时误触发限制和跨日保存失败时覆盖旧数据。应用限速核验后再通知硬件卸载调度器。
- 修复热点重开、设备换址、并发修改和子队列撤销时的归属判断及重放错误。失败后保留可重试记录，保护系统和其他模块的规则。
- 修复旧的硬件卸载通知被重放、设备离线仍进入活跃档位、写入中断污染月配额和跨期重复计费。真我 Neo7 Turbo 的实际耗电仍需同机对照。
- 修复桥接失败后的连接恢复、配置损坏与升级回退、共享内存重建和退出清理。更新与恢复先核实输入和目标代次。
- 修复统计归档误删配置备份、计数溢出、离线和过期地址误归属、诊断将不可见流量当成正常零值。内置 DPI 规则包同步版本标记，未扩大采集范围。

### 升级和回退

先保存原模块包与配置备份，关闭热点后安装并重启。核实服务、管理入口和策略，保留原包直至完成验证。回退前先撤销候选版的运行时规则，再按[真机指南](https://github.com/lcx08091-source/hnc-v6/blob/v6.2.0-rc.1/docs/ANDROID-v6.2.0.md)恢复原包和匹配的配置。勿把未脱敏配置或令牌附到公开反馈中。

## [6.1.1] - 2026-12-13

正式版，`versionCode=6010001`。

### Added

- 支持在 WebUI 手动检查更新。稳定版通道只显示正式版，Dev 通道也包含预发布版。没有更新的预发布版时，Dev 跟随稳定版。支持本机桥接的 ARM64 管理器可单独切换订阅，32 位包保持手动更新。
- 支持通过本机模块管理器 WebUI 或 root 终端免重启暂停和恢复 HNC。请先关闭热点。暂停会停止后台服务并撤销 HNC 的限速、封锁、DNS 接管和本机防火墙规则。配置保留，重启后仍保持暂停。浏览器面板会离线，恢复需使用本机管理器或 root 终端。

### Fixed

- 修复部分 KernelSU Next 环境中 WebUI 只收到 HTTP 状态标记、无法读取响应正文的问题。修复护航页连接抽屉超出屏幕和页面隐藏后仍追加请求的问题。
- 修复关闭热点后仍将旧接口判为活跃、无设备时反复巡检，以及离线设备的限速规则持续影响硬件加速的问题。联发科平台仅修改已识别且能读取原值的加速开关，写入后回读核验，恢复失败时保留记录供重试。
- 亮屏自训在熄屏或无法确认屏幕状态时暂停。修复服务重启或恢复配置后限时快训未按期结束，以及关闭采集后仍探测本机应用流量的问题。
- 修正 eBPF 统计表切换和 `dumpsys` 带标签流量可能造成的重复计量。功耗自测会标明样本不足、过期或调度计数不可用。CPU 用量和线程调度次数无法直接推算整机耗电或唤醒次数。
- 修复过期的黑名单重试覆盖新操作、仅设置上行限速时误清下行，以及限速、配额或双栈防火墙部分生效时显示成功的问题。恢复规则后重新核验动态带宽，配额执行失败后保留重试。
- 对同一设备配置丢包或抖动模拟与按应用限速时，界面会提示队列冲突。修复只设抖动时参数丢失的问题。缺少正态分布表时改用均匀分布，操作持续遇到锁占用时会提示重试。

### Internals

- 上游规则导入在输入缺失或没有有效结果时保留原文件。增加 arm64、armv7 安装包检查和压缩后 WebUI 桥接测试。

真我 Neo7 Turbo（天玑 9400e）的掉电反馈和 KernelSU Next 桥接兼容性仍需对应真机复测。详见 [兼容性说明](https://github.com/lcx08091-source/hnc-v6/blob/v6.1.1/COMPATIBILITY.md)。

## [6.1.0] - 2026-12-02

正式版，`versionCode=6010000`。稳定版 OTA 升级至 `v6.1.0`。

### Changed

- 汇总 v6.1.0 候选阶段的更新，包括智能护航、本机应用联网与隐私诊断、热点连接和射频诊断。
- HTTP 静态资源支持 gzip 与内容版本缓存。默认 HTTP 首屏 JavaScript 约 683 KB，继续兼容管理器 WebView 的经典脚本入口。

### Fixed

- 单台在线设备的 HTB 类丢失时重放规则并保留根队列。修复已关闭的限速重新生效、多行配置漏恢复和锁竞争时旧限速失效。
- 数据面诊断分别展示配置速率、内核上限和实测速率，并报告队列读取失败。修正 IPv6 控制报文残留设备限速标记。
- HTTP 后台循环分别隔离 panic，外部命令复用进程组清理逻辑。主要 Go 写入进程共用运行盘余量检查和原子替换锁。

## [6.1.0-rc.12] - 2026-12-02

候选测试版，`versionCode=6009312`。稳定版 OTA 通道指向 `v6.0.1`。

### Fixed

- 修复已关闭的限速在恢复时重新生效、多行配置漏恢复，以及 tc 锁竞争导致旧限速标记被移除的问题。
- 看门狗检测到单个在线设备的 HTB 类丢失时重放规则，保留根队列。完整恢复遇到锁竞争时安排重试。
- 数据面诊断分别显示配置速率、内核上限和实测速率。上行队列读不到时显示不可用。修正 IPv6 控制报文残留设备限速标记的问题。
- 修复 HTTP 实例锁打开失败后仍继续启动，以及 conntrack 订阅关闭后短暂显示在线的问题。

### Changed

- WebUI 打包时压缩经典脚本。默认 HTTP 首屏 JavaScript 约 683 KB，静态资源 gzip 后约 322 KB。液态玻璃折射脚本按主题加载。
- 主要 Go 写入进程共用运行盘容量检查与原子替换锁。外部命令复用进程组清理逻辑。

## [6.1.0-rc.11] - 2026-12-02

候选测试版，`versionCode=6009311`。稳定版 OTA 通道继续指向 `v6.0.1`。

### Fixed

- HTTP 后台循环分别捕获 panic，异常后退避重启，并在健康接口记录次数。
- HTTP 首页和静态资源支持 gzip、ETag 和内容版本缓存。HTTP 首页延后载入智能护航脚本，进入护航页时立即加载。
- HTTP 服务和看门狗共用进程组清理。运行目录的主要大文件写入检查内存盘余量。
- 手动重同步和看门狗上报真实的规则恢复失败。数据面诊断补充上下行 HTB 队列积压和速率样本状态。

## [6.1.0-rc.10] - 2026-11-26

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式封版前的第十候选全栈 96 路三波联动深审闭环版（`versionCode=6009310`），集中落地封版前 96 路跨层联动审计与红队实证确认的全部阻断与高优修复，涵盖热点硬件加速原值持久化防跨重启锁死、120Hz 滑动实时 RGB 棱镜色散与底栏独立透镜真折射重构、真机 5G-A 多载波与 Wi-Fi 7 MLO 4D 信号探测重构、配置保险箱恢复保留热点密码与防明文泄露、随机 MAC 同型机防误并红线守卫，以及全栈内核数据面、守护进程与升级回滚加固；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第十三阶段 · 96 路深审全栈收口、滑动实时 RGB 色散、5G-A/Wi-Fi 7 MLO 探测重构与数据面闭环封版
- **Fixed · 热点硬件加速开关原值持久化备份与跨重启/卸载精准还原 (`./bin/hnc_offload_guard.sh` + `./service.sh` + `./uninstall.sh`)**: 将用户原始系统级热点硬件加速状态（`tether_offload_disabled`）主备份由易失内存盘迁入持久化 `data/orig_tether_offload_disabled`（同步镜像 `run/` 兼容运行态探针），补齐单开域名/连接封锁或加密 DNS 时的硬件快路径压制守卫，并在模块卸载时派生脱离模块目录的后台任务等待 `sys.boot_completed=1` 还原原值，彻底根除压制态重启手机后硬件加速开关被永久锁死为关闭的问题。
- **Changed · 120Hz 滑动实时 RGB 棱镜色散、底栏独立透镜真折射重构与连续弹簧动效引擎 (`webroot/index.html` + `webroot/css/*` + `webroot/js/fx.js` + `webroot/js/devices.js` + `webroot/js/main.js`)**: 废除列表滚动期间一刀切拔除折射滤镜导致的色散消失与停手跳变，锁定单滤镜实时维持高帧率 RGB 棱镜色散并根据滚动速度连续调制红青边缘内阴影；重构底栏 `#tabbar` 光学层级为 `.tabbar-bg` 磨砂底板与同级独立 `#lens` 放大透镜直采实景折射，修复 `prism` 模式下卡片级动态侧光变量继承失效，构建单 `rAF` 连续弹簧循环与 `data-dirty` 输入防冲刷守卫，彻底告别轮询冲回旧值与动画打断。
- **Changed · 真机 5G-A 多载波与 Wi-Fi 7 MLO 4D 信号探测重构 (`daemon/hnc_httpd/signal_monitor.go` + `webroot/js/main.js`)**: 拦截 `telephony.registry` 缓存与未注册邻区 `mCellInfo` 覆盖主服务小区信号导致的 `9dB` 偏差，联动 `isub` 补齐 Android 16 双卡 `SubID` 选槽、`mCellBandwidths` 载波带宽与切卡清历史；重构 Wi-Fi 7 MLO 多链路解析以择优锁定 5GHz/6GHz 高速主链并提取 Wi-Fi 代际、信道号与频宽，修复弱 Wi-Fi 信号色阶误染亮绿及 `0 dB` 临界真实 SINR 被吞掉的问题。
- **Fixed · 配置保险箱恢复保留热点密码、导出防明文泄密与随机 MAC 红线保护 (`daemon/hnc_httpd/v6_blackbox_backup.go` + `daemon/hnc_httpd/rmac_guard.go` + `daemon/hnc_httpd/mac_merge.go` + `webroot/js/settings.js` + `./bin/debug_bundle.sh`)**: 整机备份恢复 `rules.json` 时自动合并保留本机原热点密码等敏感键并同步触发访问门禁与加密 DNS 规则刷新（超时放宽至 `60s`），堵住设置页直接复制原始 `rules.json` 及转义引号截断导致的密码明文泄露；收紧同型号匿名随机 MAC 自动合并门槛（严禁无主机名新设备自动继承黑名单，且要求至少命中 2 款小众共现应用），死守不对随机 MAC 新访客默认限速或阻拦的红线；同步消除明文隐私安检合规哈希/掩码误报、本机守护沙盒 UID 漏映射与 VPN 流量翻倍、双接口在线口径分裂及 `ECH` 低分盲猜误限共享 CDN 等问题。
- **Fixed · 全栈内核数据面、C 守护进程、单芯片抓包、观察窗防误回滚与 32 位 OTA 加固 (`src/dpid/bpf/hnc_clsact.bpf.c` + `./bin/*.sh` + `daemon/*` + `src/launcher/hnc_launcher.c` + `.github/workflows/build.yml` + `tools/ui_mock/fake_api.js` + `data/*`)**: 修复拉黑设备快路径驱逐与 eBPF 高位掩码匹配、IPv6 下行标记缺失被 `1:8010` 抢占、单应用临时 `mid` 撞车与清限速悬空旧 `ceil`、多脚本遇 `xtables.lock` `rc=4` 误剥 `-w 2`、VPN FakeIP 回包黑洞与本机防火墙切网重同步；修复 `hotspotd` 500ms 轮询坍缩与半包命令拦截、`hnc_launcher` 孤儿锁碰撞死循环、单芯片手机关热点残留 `wlan0` 误抓家庭 Wi-Fi，以及升级 10 分钟观察窗内手动重启服务双计 PID 误回滚问题；移除 32 位 `armv7.zip` 内指向 `-arm64.zip` 的 `updateJson` 行并补齐 `COMPATIBILITY.md` 版本门禁与 `fake_api.js` 仿真对齐，全仓 34 个策展规则分包与 JA4 指纹库同步升至 `v6.1.0-rc.10`（`6009310`）。

## [6.1.0-rc.9] - 2026-11-26

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式封版前的第九候选液态玻璃三版本精调版（`versionCode=6009309`），集中落地液态玻璃三套光学配方精调（「纯透无框 / 棱镜色散 / 凝脂水滴」）、消除卡片静态白框与假蓝底光、恢复顶层操作胶囊真透射磨砂、升级裸文字零灰黑框 8 频段视口柔晕、根除壁纸双重模糊，并修复 `content://` 独立预览存储沙箱与折射引擎兼容问题；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第十二阶段 · 液态玻璃三版本光学配方精调、零灰黑框柔晕与 `content://` 预览折射兼容封版
- **Added · 液态玻璃三版本光学配方精调「纯透无框 / 棱镜色散 / 凝脂水滴」 (`webroot/css/*` + `webroot/js/*` + `webroot/index.html`)**: 新增三套风格鲜明的液态玻璃光学预设——「纯透无框」呈现零描边空气感极简透射，「棱镜色散」引入边缘微光谱色散折射质感，「凝脂水滴」呈现温润饱满的水滴高光与圆融张力，支持按审美偏好与壁纸色调一键切换。
- **Changed · 消除卡片静态白框与假蓝底光、恢复顶层操作胶囊真透射磨砂 (`webroot/css/*` + `webroot/index.html`)**: 移除液态玻璃卡片生硬的静态亮白描边与人造假蓝底光染色，让卡片边缘忠实映射真实壁纸色彩；同步恢复顶栏与悬浮操作胶囊的真实透射磨砂光学层，兼顾晶莹层次与触控焦点辨识度。
- **Changed · 裸文字零灰黑框 8 频段视口柔晕与壁纸双重模糊消除 (`webroot/css/*` + `webroot/js/fx.js` + `webroot/js/main.js`)**: 摒弃分区裸露文字外围显脏的半透明灰黑底框，升级为贴合字形的 8 频段视口光学柔晕衬影，在斑驳树叶等高反差壁纸上保持零框感通透可读；理顺离屏散景画布与卡片 `backdrop-filter` 职责边界，彻底消除壁纸被重复叠加模糊导致的发糊发闷。
- **Fixed · 修复 `content://` 独立预览存储沙箱与折射引擎兼容及 `v6.1.0-rc.9` 版本对齐 (`tools/ui_mock/*` + `webroot/js/*` + `data/*`)**: 修复 Android 本地文件选择器以 `content://` 协议打开独立预览 HTML 时因不透明源（opaque origin）触发 `localStorage` 沙箱异常及离屏折射采样受阻的问题，实现免权限沙箱内存回退与折射引擎无缝兼容；同步将内置 34 个策展规则分包与 JA4 指纹库升级至 `v6.1.0-rc.9`（`6009309`）。

## [6.1.0-rc.8] - 2026-11-26

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式封版前的第八候选视觉光学打磨版（`versionCode=6009308`），集中落地六席会诊专项壁纸光学重构，全面还原自定义壁纸下水滴液态玻璃的通透折射质感、拆分液态玻璃与毛玻璃双材质光学分层、将壁纸景深渲染升级至 `540p` 高清焦外散景管线，并为斑驳树叶等明暗交错壁纸上的裸露文字补齐通透微晶托底；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第十一阶段 · 六席会诊壁纸光学重构、水滴液态玻璃通透还原与 `540p` 高清焦外散景管线封版
- **Changed · 自定义壁纸水滴液态玻璃通透折射质感还原 (`webroot/css/*` + `webroot/js/*`)**: 去除自定义壁纸模式下压暗发闷的厚重遮罩底色，还原水滴级液态玻璃边缘高光折射、镜面菲涅尔反射与通透景深层次，让壁纸光影色彩自然穿透卡片表面而不泛灰发糊。
- **Changed · 液态玻璃与毛玻璃双材质独立分层 (`webroot/css/*` + `webroot/js/*`)**: 将「液态玻璃（Liquid）」与「毛玻璃（Frosted）」彻底拆分为两套正交的光学材质参数——液态玻璃主打低雾度清亮水滴折射与灵动高光描边，毛玻璃主打细腻柔雾磨砂漫射与温润底板，切换材质即刻呈现截然不同的真实物理质感。
- **Changed · 升级 `540p` 高清焦外散景渲染管线 (`webroot/js/fx.js` + `webroot/js/settings.js`)**: 将自定义壁纸离屏模糊画布分辨率升级至 `540p` 高清采样管线，保留流畅帧率与零闪烁双缓冲优势的同时，消除低分辨率降采样带来的马赛克色块与涂抹感，呈现光学镜头般自然柔和的焦外散景过渡。
- **Fixed · 斑驳树叶壁纸裸文字微晶托底修复与 `v6.1.0-rc.8` 版本对齐 (`webroot/css/*` + `webroot/index.html` + `data/*`)**: 针对阳光穿透斑驳树叶等局部明暗剧烈交替的花哨壁纸场景，为分区小标题与状态副文案等原本直接裸露在壁纸上的文字补齐克制通透的微晶胶囊托底与柔和光学衬影，兼顾水滴通透感与全天候清晰可读；同步将内置 34 个策展规则分包与 JA4 指纹库升级至 `v6.1.0-rc.8`（`6009308`）。

## [6.1.0-rc.7] - 2026-11-25

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式封版前的第七候选全栈联动深审与真机打磨版（`versionCode=6009307`），集中落地新一轮 96 路三波跨层联动深审与真机实测收口项，全面根治隐私安检误报与代理网卡重复告警、护航页弹窗白板与液态抽屉塌陷、自定义壁纸 12 态对比度与实时模糊闪烁、半屏双标题与底栏遮挡、双卡 5G SA 误判 NSA 与隔天旧样本假强干扰、原生数据面反向锁序死锁与速率 8 倍单位错位，以及健康诊断截断等细节；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第十阶段 · 96 路三波联动深审闭环、隐私安检零误报、壁纸光学重塑与真机双卡/数据面根治封版
- **Fixed · 隐私安检误报根治、`FlClash` 代理虚拟网卡去重与 `TIME_WAIT` 伪 `UID 0` 消除 (`src/dpid/leakguard/*` + `src/dpid/*` + `daemon/hnc_httpd/*`)**: 收紧明文凭据识别的短字段门槛与熵值校验，不再把普通网页/接口里的短业务会话号 `sid` 误判为账号密码泄露，同时彻底过滤 Android 系统统一返回的隐私占位假网卡地址 `02:00:00:00:00:00`；自动避开 `FlClash` 等本机 `tun+` 代理虚拟网卡回流抓包导致的同一请求三重重复告警，并修复连接进入内核 `TIME_WAIT` 收尾阶段后因原套接字释放被错标为系统 `UID 0` 的问题。
- **Fixed · 护航实时联网点击白板框根治、连接抽屉液态塌陷修复与半屏双标题/底栏遮挡清除 (`webroot/js/vector_v6.js` + `webroot/js/sheets.js` + `webroot/css/*` + `webroot/index.html`)**: 修复在「护航 -> 实时联网」点击应用查看详情时弹出空白板框的问题，补齐液态玻璃模式下连接详情抽屉的背景折射层级与高度撑开逻辑以根治抽屉塌陷；统一收口半屏弹窗顶部结构，消除外层与内层双标题重影，并补齐底部安全区留白防止操作按钮被导航底栏遮挡。
- **Changed · 自定义壁纸 12 态高对比光学底色重构与 `60fps` 离屏小画布零闪烁实时模糊 (`webroot/js/fx.js` + `webroot/js/settings.js` + `webroot/css/*`)**: 重构自定义壁纸在浅色/深色、不同玻璃浓度与明暗壁纸组合下的 12 态高对比度光学底色矩阵，确保深浅花哨壁纸上文字与微晶卡片始终清晰通透不刺眼；将壁纸景深模糊升级为离屏降采样小画布双缓冲渲染，调节模糊档位与切换页面时全程 `60fps` 丝滑过渡、零黑屏零闪烁。
- **Fixed · 真机模拟模式与离线预览设备离线修复及 L3 `eBPF clsact` / 系统硬件加速四态理顺 (`daemon/hnc_httpd/*` + `webroot/js/*` + `tools/ui_mock/fake_api.js`)**: 修复真机调试模拟模式与前端离线预览（`fake_api.js`）下示例客户端全部显示离线无法演练管控动作的问题；理顺运行自检与设置页中内核 L3 `eBPF clsact` 软件流控加速与手机系统热点硬件加速的四态独立展示（硬件加速已关闭 / 已由模块自动压制 / 热点待机未激活 / 固件硬旁路需手动关闭），告别两套加速概念混淆误导。
- **Fixed · 真机双卡 5G SA 误判 NSA 修复与 27 小时过期样本假「强干扰」根除 (`daemon/hnc_httpd/signal_monitor.go` + `webroot/js/*`)**: 校准双卡手机当前活跃上网卡的 5G 独立组网（SA）与非独立组网（NSA）状态提取优先级，根治真机明明驻留 5G SA 却被副卡或残留字段带偏显示为 NSA 的问题；为射频历史采样引入严格新鲜度过期淘汰窗口，彻底杜绝拿 27 小时前的隔天旧样本计算出假「强邻区同频干扰」误报。
- **Fixed · 原生数据面反向锁序死锁消除、连接速率 8 倍单位错位校准与 `/api/json_health` / 哨兵 `awk` 修复 (`daemon/hnc_httpd/*` + `src/dpid/*` + `./bin/*.sh` + `data/*`)**: 统一原生数据面状态锁与流控执行锁的单向加锁顺序，彻底消除高并发切网与调速交叠时的反向锁序死锁隐患；修复连接级实时速率字节（`B/s`）与比特（`bps`）换算混用导致的 8 倍数字虚高错位；修复 `/api/json_health` 大输出缓冲区截断导致健康面板偶发解析残缺及后台哨兵脚本 `awk` 正则转义告警，并将内置 34 个策展规则分包与 JA4 指纹库同步升级至 `v6.1.0-rc.7`（`6009307`）。

## [6.1.0-rc.6] - 2026-11-24

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式封版前的第六候选全栈联动深审收口版（`versionCode=6009306`），落地 96 路三波跨层联动深审与红队实证核验确认的全部高优修复，涵盖待机零唤醒探活隔离、双卡信号监测「幽灵卡 3」根治、看门狗 PID 复用防误杀、拉黑解封孤儿 IP 黑洞修复、共享支付基建防连坐、本机防火墙公网端口收紧与多用户分身保护、KSU 整机备份导出鉴权补齐，以及设备限速模板与双域手术刀加固；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第九阶段 · 96 路跨层联动深审加固、待机省电止血与双域安全防误伤封版
- **Fixed · 待机零唤醒探活隔离与纯蜂窝冷启动本机防火墙提速 (`daemon/hnc_httpd/middleware.go` + `daemon/hnc_httpd/power_activity.go` + `./service.sh` + `./action.sh`)**: 将看门狗周期健康检查（`/api/health`）与未登录公开页面从前台活跃触摸计时器中彻底剥离，根治后台探活每分钟续命导致手机开启热点息屏后无法进入 180 秒深度省电档位与零唤醒休眠的问题；同步修复未开 Wi-Fi 与热点的纯蜂窝冷启动等待耗时，确保开机即刻恢复本机四档防火墙并顺畅打开管理页。
- **Fixed · 双卡信号监测「幽灵卡 3」根治与跨月计费/自愈链路对齐 (`daemon/hnc_httpd/signal_monitor.go` + `daemon/hnc_httpd/quota_global.go` + `daemon/hnc_httpd/dns_forwarder.go`)**: 补齐实时信号监测的 `Phone Id` 段落边界与大小写日志头兼容，严格过滤无效订阅号（`2147483647`）、`pid>=2` 虚拟软 SIM 槽位及 `v4-` CLAT 接口前缀，彻底消灭信号面板复现第 3 张「幽灵卡」及卡 2 上网被错判为卡 1 压速的问题；修复跨月零点切换瞬间流量账单核对与切网瞬间上游 DNS 健康探测窗口重置。
- **Fixed · 看门狗 PID 复用防误杀与拉黑解封孤儿 IP 黑洞清除 (`src/dpid/cmd/hnc_watchdog/*` + `./bin/apply_device_rule.sh` + `./bin/iptables_manager.sh` + `daemon/hnc_httpd/*`)**: 看门狗巡检与超时回收外部守护进程前新增 `/proc/<pid>/cmdline`（回退 `comm`）身份核验，杜绝进程退出后系统复用同一 PID 导致误杀无辜系统进程；拉黑设备时持久化记录当时的 IP 并补齐 MAC 源地址约束，确保设备离线或重连换 IP 后解封时干净拆除旧 DROP 规则，不再让后续分到同 IP 的新设备无故断网。
- **Fixed · 共享支付基建防连坐与支付宝规则独立拆分 (`data/dpi_rules.d/32-alibaba.json` + `daemon/hnc_httpd/app_time.go` + `daemon/hnc_httpd/app_limit_shared.go` + `./bin/apply_app_limits.sh`)**: 将 `alipay.com` 从「淘宝/天猫」规则中拆出为独立的「支付宝」金融类（`finance`）规则，并在单应用限速、应用每日限时与按类别封锁下发时自动剔除 `shared_infra.txt` 公共共享底座域名，限制淘宝或禁用购物娱乐类别时不再连带断网支付宝收付款。
- **Fixed · 本机防火墙公网端口豁免收紧、多用户分身防自锁与 KSU 备份鉴权补齐 (`daemon/hnc_httpd/self_firewall.go` + `./bin/self_firewall_sync.sh` + `daemon/hnc_httpd/webui_access.go` + `webroot/js/vector_v6.js`)**: 将 `:8443`/`:8444` 管理端口放行规则严格收紧至回环与本机局域网目标地址，封堵受控应用连接外网同号端口绕过防火墙的漏洞；防自锁 UID 校验升级按 `uid % 100000` 识别多用户与应用双开分身；补齐本机 KSU WebView 整机配置备份导出鉴权衔接与多处双域连接手术刀、抽屉返回键交互细节。
- **Fixed · 设备单向限速模板 `"0mbit"` 阻断修复、非 `.1` 上游网关保护与 CI 刷机包门禁升级 (`daemon/hnc_httpd/action.go` + `webroot/js/devices.js` + `.github/workflows/build.yml` + `./bin/artifact_sanity_check.sh` + `test/*`)**: 修复前端解除限速或配置单向限速模板传入 `"0mbit"` 触发 `400` 报错阻断及漏清延迟规则的问题，新增手机热点网关非 `.1` 时对同网段 `.1/.254` 上游路由器的防误拦保护；升级 32 位 ARMv7 切片/数组步长 8 字节对齐门禁、日志轮转单测断言串联、CI 标签与 `module.prop` 版本强一致校验，并在刷机包门禁补齐全部编译产物核验及禁止 `fake_api.js` / `tools/` 混入拦截。

## [6.1.0-rc.5] - 2026-11-24

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式封版前的第五候选双域进化版（`versionCode=6009305`），把网络与隐私防护范围从「只管连热点的设备」全面扩展为「热点设备 + 手机本机双域守护」，同时完成热点与本机连接精准拆分、护航页克制玻璃视觉重编、本机连接手术刀与凭据/身份证号明文防泄露、机身与电池双温度传感器校准及五页联动优化；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第八阶段 · 热点与本机双域连接精准拆分、全新「本机守护」中心与克制玻璃护航页重编
- **Changed · 热点连接与手机本机连接精准拆分 (`src/dpid/shm/*` + `src/dpid/*` + `daemon/hnc_httpd/*` + `webroot/*`)**: 升级 `16KB` 共享内存至 `SchemaVersion=3`（新增 `HostFlows` 独立计数槽位），将连热点设备的转发连接（`hotspot_flows`）与手机自己后台产生的本机连接（`host_flows`）彻底分开统计；未开热点或零设备连接时，热点连接数如实归零，彻底告别手机自身后台连接混入热点状态栏导致的数字虚高与误判。
- **Changed · 护航页全套克制玻璃风格重编与五页丝滑联动 (`webroot/css/*` + `webroot/js/vector_v6.js` + `webroot/index.html`)**: 全面重做「护航」中心视觉层次，去除厚重浮夸色块与生硬边框，统一收敛为通透内敛的微晶克制玻璃卡片体系（全面兼容浅色、深色、液态玻璃与自定义壁纸）；打通设备、应用、护航、统计与设置五大页面的跨页一键跳转、状态同步与返回定位，查看异常流量或温度预警后可直达对应管控面板。
- **Added · 全新「本机守护」中心：实时联网透视、后台耗流耗电排行与本机四档防火墙 (`daemon/hnc_httpd/*` + `./bin/self_firewall_sync.sh` + `webroot/*`)**:
  - **实时应用联网透视与后台耗流排行 (`/api/local_apps/traffic`)**: 基于系统内核 `netd_shared` BPF 统计表只读感知（按需 8 秒短租约激活，退出页面自动停表零耗电），一眼看清手机上每个应用此刻的实时上下行网速，并清晰拆出后台偷偷跑掉的移动数据与 Wi-Fi 流量排行。
  - **后台耗电、持锁与基带唤醒排行 (`/api/local_apps/power`)**: 流式单飞解析充电后系统耗电账单，直观揪出息屏后台偷偷掉电（毫安时 `mAh`）、长时间霸占唤醒锁（Wakelock）不让手机休眠、以及频繁唤醒 5G 射频基带耗电的元凶应用。
  - **零抓包实时明文检测与本机四档安全防火墙 (`/api/local_apps/privacy_audit` + `./bin/self_firewall_sync.sh`)**: 日常无需开启抓包即可实时发现本机应用发往明文 HTTP 端口、绕过加密 DNS 直连 `:53` 端口及连接广告追踪 SDK 的行为；支持按应用一键切换「正常放行 / 仅禁明文 HTTP（倒逼走加密 HTTPS 不断正常联网）/ 禁移动数据（仅允许连 Wi-Fi）/ 全局禁网」四档防火墙，自动同步管住 Android 13+ 广告沙盒伴生进程（`uid+10000`），并内置系统核心进程与管理界面六道防自锁保护。
- **Added · 本机连接手术刀秒断与账号凭据 / 身份证号明文防泄露 (`daemon/hnc_httpd/*` + `src/dpid/*` + `webroot/*`)**: 连接手术台新增「手机本机连接」视图，支持通过内核 `SOCK_DESTROY` 秒级掐断本机顽固后台连接或临时冻结异常远端地址且不影响其他正常应用；深度明文隐私安检新增登录口令/鉴权令牌（`CREDENTIAL`）与经国家标准校验位严格核验的 18 位身份证号（`ID_CARD`）明文外发告警，支持一键封堵泄露域名或直连明文 DNS。
- **Fixed · 机身壳温与电池双温度传感器精准校准及待机实时刷新 (`daemon/hnc_httpd/v6_thermo_cruise.go` + `COMPATIBILITY.md` + `ARCHITECTURE.md`)**: 温控巡航新增机身表皮/壳温传感器（`/sys/class/thermal` `shell_*` / `skin*`）与电池温度双源交叉校准——即便手机刷入了把电池温度人为改低 `-10°C` 的快充伪装模块（如 `fopbatt`），也能自动识破偏置并改按真实机身发热温度精准控温防烫手；同时支持在未开热点待机状态下零副作用实时刷新机身与电池温度读数。

## [6.1.0-rc.4] - 2026-11-23

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式封版前的第四候选深度排雷版（`versionCode=6009304`），集中完成全仓底层可靠性、双卡物理卡槽真值、内存盘防写爆、共享内存热升级安全、多自动器带宽保底仲裁、防误伤护栏、待机零唤醒与架构文档全量对齐；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第七阶段 · 封版前全栈深度排雷、真机边界加固与架构文档闭环
- **Fixed · 原生 `dumpsys isub` 双卡物理槽位识别、消灭「第 3 张幽灵卡」与 `BOOTCLASSPATH` 透传修复 (`daemon/hnc_httpd/sim*.go` + `daemon/hnc_httpd/phone_usage_sim.go` + `./bin/*.sh`)**: 切换至原生 `dumpsys isub` 与 `dumpsys telephony.registry` 权威链路，严格按在位物理卡槽 `simSlotIndex`（卡 1 / 卡 2）映射并优先识别 `activeDataSubId` 当前上网数据卡，剔除已拔出历史换卡遗留自增 `subId` 与虚拟漫游/副流量槽位；开机瞬态未归属蜂窝字节自动按唯一上网卡或系统 `NetworkStats` 归并校正，彻底根除双卡手机并列冒出第 3 张「未知卡」卡片；同步修复控制面调用 `content`、`settings`、`cmd`、`am` 等系统命令时清空 `BOOTCLASSPATH` / `SYSTEMSERVERCLASSPATH` 导致的静默空输出。
- **Fixed · 本机自训练工坊迁出 `32MB tmpfs` 内存盘与 `.tmp` 孤儿文件清理 (`src/dpid/*` + `daemon/hnc_httpd/*` + `./service.sh`)**: 将本机真值自训练工作台产生的样本与蒸馏流水（`self_attrib.*.jsonl`、`label_samples.*.jsonl`、`self_fg.*.jsonl`、`apk_domains.json` 等）全量迁出 `/data/local/hnc/run`（`32MB tmpfs`）至持久化 `/data/local/hnc/data/self_studio/` 子目录并实施容量硬上限轮转；加固全仓原子写文件函数，在写入、刷盘或重命名任一步失败（含 `ENOSPC` 空间不足）时立即删除临时文件，杜绝 `0` 字节 `.tmp.*` 孤儿残留。
- **Fixed · `shm_vector.bin` v2 热升级防乱码与 32 位 ARMv7 8 字节对齐门禁 (`src/dpid/shm/*` + `daemon/hnc_httpd/*` + `.github/workflows/build.yml`)**: 升级 `16KB` 共享内存头部为 `Magic=HNCVSHM1` + `SchemaVersion=2` + `PayloadSize` 强校验并补齐读写内存屏障，跨版本热升级或结构版本不一致时自动平滑回退 JSON 通道防错位乱码；全仓核查并锁死 64 位字段与原子计数器 8 字节边界对齐，配合 CI `GOOS=android GOARCH=arm GOARM=7` 编译与对齐测试门禁彻底消除 32 位 `armeabi-v7a` 未对齐崩溃隐患。
- **Fixed · `RootShaperArbiter` 多自动器保底带宽仲裁与三量纲温度异常熔断 (`daemon/hnc_httpd/*` + `./bin/tc_manager.sh`)**: 新增统一根带宽仲裁器协调全局整形、`5G Autorate` 自适应带宽与 `ThermoCruise` 温控巡航对 `1:1` 根类带宽的调速请求，设立全局最低保底带宽地板（下行 `5Mbps` / 上行 `2Mbps`）与平滑恢复回差并在界面明确展示压速原因；电芯与热区温度读取升级为毫摄氏度、十分之一度与摄氏度三量纲自适应归一化，读数超出 `[-20°C, 100°C]` 合理物理区间时立即熔断跳过防误降速。
- **Fixed · `FlowScalpel` 精准防误伤、`LeakGuard` 共享网关防连坐、门户认证逃生与高通硬件加速截流核验 (`daemon/hnc_httpd/*` + `src/dpid/*` + `./bin/connblock_sync.sh` + `./bin/hnc_offload_guard.sh`)**: 收紧连接手术台 `HNC_SCALPEL` 精确匹配条件并对本机网关、DNS 与管理端口硬豁免防误断网；`LeakGuard` 封禁严守公共 CDN 与共享云网关边界，优先阻断精确域名防连坐误伤主流正常应用；DNS 接管 `serve-stale` 弱网保活期间对酒店/校园网 Captive Portal 联网探测流量强制直通放行确保认证页正常弹出；强化高通热点硬件加速 `tether_limit_map` / IPA 快路径截流比例计算与自动压制、系统设置关闭双路径修复指引。
- **Changed · 待机 Netlink 零唤醒、全仓零假数据收口与架构/兼容文档重写闭环 (`ARCHITECTURE.md` + `COMPATIBILITY.md` + `daemon/*` + `src/*` + `webroot/*` + `data/*`)**: 收口热点关闭与零连接空闲期的 Netlink 监听与后台轮询实现待机零无效唤醒，彻底清理生产路径残留模拟/估算兜底值并对不支持项如实返回明确原因；将 `ARCHITECTURE.md`（保留打包期版本注入占位符）重写对齐至 `v6.1` 六大核心原生组件与三级数据面真实架构，将 `COMPATIBILITY.md` 按三层实测证据边界如实校准，同步更新 34 个内置规则分包、JA4 指纹库与 CI 全套静态/双架构/单测门禁至 `v6.1.0-rc.4`（`6009304`）。

## [6.1.0-rc.3] - 2026-11-23

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式版前的第三候选封版（`versionCode=6009303`），正式将前台正在用应用识别默认切入「智能防抖」引擎并补齐长视频缓冲、语音听歌伴随轨与锁屏防推送篡位多场景体验，收口「强制 QUIC 回落 TCP」排障兜底归位与双栈数据面清理/盲态识别闭环，同时全面清除全界面研发黑话与历史实验标签；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第六阶段 · 前台识别「智能防抖」正式扶正、QUIC 回落兜底加固与全界面去黑话封版
- **Changed · 前台应用识别正式扶正「智能防抖」引擎并补齐多场景体验 (`daemon/hnc_httpd/*` + `src/dpid/*` + `webroot/*`)**: 新装机与未手动改过识别档位的设备默认启用第三代威布尔半马尔可夫「智能防抖」引擎；补齐长视频分段缓冲间隙零流量前台保持、边打语音电话或后台听歌边刷其他应用时的伴随轨自动分离，以及设备锁屏休眠期间拦截后台消息推送抢占前台状态；同步将设置页切换项重塑为直观的「智能防抖（推荐）/ 灵敏实时（经典）」双档通俗说明。
- **Fixed · 「强制 QUIC 回落 TCP」归位排障兜底与双栈数据面/盲态识别加固 (`./bin/iptables_manager.sh` + `daemon/hnc_httpd/*` + `src/dpid/*` + `webroot/*`)**: 将「强制 QUIC 回落 TCP」移至「应用识别与 DNS 策略」卡片底部排障兜底位，重写防加密 DoH3 绕过、网络切换连接迁移漏首包、开启代理小 MTU 链路视频转圈及短视频突发抢网四大通俗适用场景说明；修复关闭热点停用时 `HNC_QUIC` 防火墙链清理遗漏与 IPv6 规则自检子串匹配误判，并打通无明文域名盲态 QUIC 握手的 `120ms` 时间因果传播与 QTP 传输参数指纹锚点。
- **Changed · 全界面去黑话重写、历史标签清理与 `v6.1.0-rc.3` 规则换牌 (`webroot/*` + `data/*` + `test/unit/test_rollback.sh`)**: 移除已稳定成熟的「DNS 解析接管」等模块标题上残留的「（实验）」标签及界面文案中的旧版 `v5.xx` 历史版本号，将设置页与运行自检弹窗中的生僻底层研发术语全面改写为用户一眼看懂的大白话说明；同步更新 34 个内置策展规则分包与 JA4 指纹库版本标识至 `v6.1.0-rc.3`（`6009303`），并补齐预发布连刷回滚黄金底包保护回归测试。

## [6.1.0-rc.2] - 2026-11-22

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式版前的第二候选封版（`versionCode=6009302`），全面收口实时信号双轨波形与四维干扰诊断、双胞胎设备防误并秒拆、VPN/透明代理礼让与双栈 TCPMSS 钳制、全芯片/全 Root 框架/跨内核/老旧 WebView 与 Safari 证书兼容，并将跨月账单迁出 `32M tmpfs` 内存盘；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第五阶段 · 实时信号双轨波形、全芯片全框架兼容大满贯与内存盘减负封版
- **Added · 热点手机实时信号双轨波形与四维干扰诊断 (`daemon/hnc_httpd/signal_monitor.go` + `webroot/*`)**: 信号诊断弹层新增 `RSRP` 信号强度与 `SINR` 信噪比双轨实时历史趋势波形图、`PCC/SCC` 多载波聚合频段胶囊条，并拆解输出邻区同频干扰、基站空口拥塞、弱覆盖边缘衰减与上行功率受限四维量化状态条，全面适配深浅双色与液态玻璃高对比度显示。
- **Added · 同型号双胞胎在线互斥与误合并一键秒拆 (`daemon/hnc_httpd/mac_merge*.go` + `webroot/*`)**: 强化家庭多台同型号手机/平板同时在线时的随机 MAC 互斥守卫，杜绝双胞胎设备误合并；新增已合并记录一键秒拆回退能力，当场独立还原原设备备注名、限速、配额与流量统计归属。
- **Fixed · VPN/透明代理礼让与双栈 TCPMSS 自动钳制 (`./bin/iptables_manager.sh` + `./bin/tc_manager.sh` + `daemon/hnc_httpd/*`)**: 自动感知本机 `tun+` / `wg+` / 透明代理分流隧道并智能礼让策略路由与 DNS 转发防止环路冲突，同步在热点转发链补齐 IPv4/IPv6 双栈 `TCPMSS --clamp-mss-to-pmtu` 自动钳制，根治开启代理或特殊 MTU 链路上网页卡白屏与 App 转圈黑洞。
- **Fixed · 多芯片天玑 `MDDP` / Pixel `gti*` / 双 Wi-Fi / 墓碑防冻与跨内核降级 (`./bin/hnc_offload_guard.sh` + `./bin/tc_manager.sh` + `./service.sh` + `daemon/*` + `src/*`)**: 深化联发科天玑 `MDDP` 硬件快径压制、Google Pixel `gti*` 虚拟热点网卡匹配、Wi-Fi 7 MLO 与双 Wi-Fi 并发并管及 Android 14–16 Cached Apps Freezer / 墓碑机制守护进程防冻结豁免；完善老旧或裁剪内核缺失 `ifb`、`sch_fq_codel`、`clsact` 或 `ip6tables` 扩展时的无感降级回退链。
- **Fixed · 四大 Root 框架与 Magisk 本机免输解锁 (`./action.sh` + `./bin/pair_gen.sh` + `webroot/json-health.html` + `daemon/hnc_httpd/web/pair.html`)**: 全面打通 KernelSU（含 Next / SukiSU Ultra）、APatch（SuperKey）与 Magisk 兼容，剥离 `json-health.html` 套在 `ksu.exec` 外层多余的 `su -c` 包装并支持浏览器模式直接调用 `/api/export` 下载诊断包；`pair.html` 补齐 Magisk 模块页操作按钮本机一键免输进入及命令行 `./bin/pair_gen.sh` 取码指引。
- **Fixed · 老内核 WebView CSS 全量回退与 Safari `<=397` 天 TLS 证书兼容 (`webroot/css/*.css` + `webroot/*.html` + `daemon/hnc_httpd/*`)**: 拆分 `apple.css` 中含 `:has(>.gi)` 的选择器防 Chromium `<105` 整条丢弃列表分隔线，补齐全站 `color-mix`（含 `@supports` 守卫防 `var()` 计算期隐形）、`inset` 四向定位、`dvh`、`clamp`、`scale`、`backdrop-filter` 与 `env(..., 0px)` 回退以兼容 Chromium 83–110 系统 WebView 与 iOS 15 Safari；自签 TLS 证书有效期严格收口至 `<=397` 天并完备 SAN 扩展。
- **Changed · 跨月账单撤出 `32M tmpfs`、命令原生化减负与全仓 `v6.1.0-rc.2` 换牌 (`daemon/hnc_httpd/*` + `src/dpid/*` + `./bin/hnc_rollback.sh` + `./bin/version_consistency_check.sh` + `data/*`)**: 将跨月持久化流量账单迁出 `/data/local/hnc/run`（`32M tmpfs`）落回持久化数据目录防止挤占内存盘与重启丢失，收敛高频外部命令派生为原生读取减负；扩展 `./bin/hnc_rollback.sh` 配置快照白名单覆盖 `leakguard_config.json`、`vector_express.json`、`update_leash.json`、`thermo_cruise.json`、`rmac_policy.json`、`webui_access.json`、`dpi_fp_prototypes.json`、`self_policy.json` 及 `v6_*.json`，同步全仓 34 个策展规则分包与 JA4 指纹库至 `v6.1.0-rc.2`（`6009302`）。

## [6.1.0-rc.1] - 2026-11-22

> **通道说明（候选发布通道 · 稳定版当前为 `v6.0.1`）**：本版本为 `v6.1.0` 正式版前的首个候选封版（`versionCode=6009301`），集中落地防误操作交互、一句话省电健康体检、弱网 DNS 保活、卡顿人话归因、四引擎深度待机停表与全栈二进制换牌；自动更新广播文件（`update.json`）继续锁死在 `v6.0.1`（`6000001`），不会向稳定版用户自动推送。

### v6.1.0 全量收尾工程第四阶段 · 候选封版体验打磨、深度待机停表与全栈统一换牌版
- **Added · 高风险操作 5s 撤销胶囊与前端零拖动滑条 (`webroot/*`)**: 拉黑设备、冻结连接与一键管控等高风险动作新增底部 5 秒「后悔药」撤销胶囊，手滑点错可当场一键撤回；全站彻底清零易在手机 WebView 滚动时误触卡顿的原生横向拖动滑条，玻璃浓度、壁纸景深模糊与遮罩护眼浓度统一升级为清脆档位点选与步进微调。
- **Added · 一句话省电健康体检单与黑匣子四维人话归因 (`daemon/hnc_httpd/*` + `webroot/*`)**: 新增直白易懂的一句话省电健康体检单，一眼看清当前热点待机档位、后台唤醒节奏与潜在耗电点；`200ms` 卡顿黑匣子升级四维人话归因引擎，将底层 RTT 突刺、队列丢包、带宽占满与射频温控采样直接翻译为上行基站拥塞、单设备跑满带宽、手机发热降速 / 上行基站波动或主动限速生效四大明白结论。
- **Added · 隐私安检忽略白名单与公共 CDN 防误杀保护 (`daemon/hnc_httpd/*` + `src/dpid/leakguard/*` + `webroot/*`)**: `LeakGuard` 明文隐私安检支持按应用或域名一键加入忽略白名单不再重复打扰，并内置公共 CDN 与多应用共享基础设施防误杀守卫，杜绝一键封禁误伤正常系统与常用软件联网。
- **Fixed · 单锁 DNS 弱网保活与切网秒清 (`daemon/hnc_httpd/dns_forwarder.go` + `daemon/hnc_httpd/dns_takeover.go`)**: 收敛 DNS 接管与探测互斥为单一排他锁串行执行，消除并发操作打架；弱网偶发超时期间智能保活现有解析规则不断网，一旦检测到蜂窝/Wi-Fi 上行网络切换立即秒清陈旧缓存恢复解析。
- **Fixed · `Vector Express` 迁至 `1:8010` 专属加速通道 (`./bin/tc_manager.sh` + `daemon/hnc_httpd/*`)**: 将救护车零排队加速类由易与第 16 号受控设备类撞车的旧类号迁移至专属 `classid 1:8010`（`handle 8010:`），双栈过滤优先级迁至 `prio 4` / `prio 5`，彻底避让 `prio 2` 应用 QoS 与镜像过滤链，启停加速零误伤。
- **Fixed · 四引擎深度待机零唤醒停表与 SHM 真降频 (`daemon/hnc_httpd/*` + `src/dpid/*`)**: 热点未开启或零客户端空闲期，四大后台巡检与采样引擎彻底停表休眠实现零无效唤醒，同时 `16KB` 共享内存（`shm_vector.bin`）按活跃等级真正降频刷写，大幅压低息屏待机功耗。
- **Changed · 全栈六大二进制与规则库版本号统一对齐及废弃脚本清退 (`.github/workflows/build.yml` + `src/*` + `daemon/*` + `data/dpi_rules.d/*` + `./bin/*` + `test/*`)**: CI 双架构流水线为 `hnc_httpd`、`hnc_dpid`、`hnc_watchdog`、`hnc_launcher`、`hotspotd`、`hnc_clsact_ctl` 六大原生二进制与内置 DPI 规则库统一注入 `v6.1.0-rc.1`（`6009301`）并严格校验；清退已废弃的 `./bin/hnc_common.sh`、`./bin/watchdog.sh` 冗余 `is_doze` 分支与残留历史工具打包步骤，刷机包剔除纯 CI 门禁脚本，测试框架横幅动态读取 `module.prop` 版本号。

## [6.1.0-beta.2] - 2026-11-22

> **通道说明（公测通道 · 稳定版当前为 `v6.0.1`）**：本版本落地 32 路全仓排查与反驳复核裁决的核心修复，覆盖内核数据面、控制面安全与省电、共享内存页对齐、看门狗优雅停机、真机脚本兼容、前端交互与 CI 发版护栏；自动更新广播文件（`update.json`）继续锁定于 `v6.0.1`（`6000001`）。

### v6.1.0 全量收尾工程第三阶段 · 32 路全仓排查复核加固版
- **Fixed · C/eBPF 栈溢出消除与 Verifier / GKI 6.1 内核兼容 (`daemon/clsact_ctl/*` + `daemon/hotspotd/*` + `daemon/tc_netlink/*`)**: 压降 eBPF 程序栈帧占用并修复校验边界，确保通过 GKI 6.1/6.6 Verifier 严格检查；收口 C/Netlink 数据面边界隐患，保障 `arm64-v8a` 与 `armeabi-v7a` 双架构编译与内核兼容。
- **Fixed · 控制面安全鉴权与待机省电止血 (`daemon/hnc_httpd/*`)**: 加固控制面敏感路由鉴权与输入校验，封堵越权与非预期绕过路径；收敛待机与空载场景下的无效周期唤醒和后台轮询开销，进一步降低息屏及无客户端时的功耗。
- **Fixed · 16KB 共享内存防 SIGBUS 与 Doze 时钟对齐 (`src/dpid/shm/*` + `daemon/hnc_httpd/*`)**: 强化 `shm_vector.bin` 16KB 共享内存文件尺寸校验、页对齐预分配与截断防护以彻底规避 `SIGBUS` 崩溃，并将双端新鲜度判定对齐至跨 Doze 单调时钟基准。
- **Fixed · 看门狗 M4 优雅停机与防误杀 (`src/dpid/cmd/hnc_watchdog/*` + `src/dpid/m4_owner.go`)**: 补齐看门狗与 M4 设备发现器停机信号收敛与子进程清理握手，修复热点启停和网卡迁移时的进程误杀与竞态滞留。
- **Fixed · 真机 Toybox / mksh / awk 兼容修复 (`bin/*.sh` + 生命周期脚本)**: 清除脚本中 Android Toybox `grep` 不支持的 BRE `\|` 与非标准参数顺序，补齐 `\r` 回车符清洗、临时目录隔离与 `mksh`/`awk` 真机边界兼容。
- **Fixed · 前端崩溃修复、零 Emoji、白名单防呆与假曲线移除 (`webroot/*`)**: 修复 WebUI 渲染空值异常导致的页面崩溃，清除界面违规 Emoji 回归纯矢量规范，补全白名单/管控操作防呆校验，并移除无真实采样支撑的占位假曲线。
- **Changed · 双环境单测补强与 CI 发版护栏加固 (`.github/workflows/build.yml` + `bin/*_check.sh` + `bin/ci_preflight.sh` + `test/*`)**: 为工作流新增顶层发布串行 `concurrency` 组防止双流竞态覆写 Release；显式区分 `git ls-remote` 标签存在（`rc=0`）、不存在（`rc=2`）与网络故障（直接中止）；刷机包排除 `testdata`、`go.mod`/`go.sum` 与 C 源码目录并严格保留 `daemon/hnc_httpd/hnc_httpd`；将 `LICENSE` 并入必需文件主清单与测试夹具自动同步，`artifact_pick_flashable.sh` 支持从含 `dpi-rules.zip` 的外层 Actions 包识别唯一 `HNC-*.zip`，并强化 `version_consistency_check.sh` 对 `update.json` 缺失、预发布链接与稳定走廊的硬拦截。

## [6.1.0-beta.1] - 2026-11-21

> **通道说明（公测通道 · 稳定版当前为 `v6.0.1`）**：本版本聚焦设备发现自愈、待机零空转省电、16KB 共享内存正式接线与数据面回执闭环，自动更新广播文件（`update.json`）继续冻结在 `v6.0.1`（`6000001`）。

### v6.1.0 全量收尾工程第二阶段 · 设备发现自愈、后台零唤醒省电与 16KB 共享内存接通版
- **Fixed · 邻居订阅韧性、句柄回收与开热点首屏零盲区 (`m4_owner.go` + `neigh.go` + `hnc_watchdog/main.go`)**: 为 `RTNLGRP_NEIGH` 套接字配置 `500ms` `SO_RCVTIMEO`、`512KiB` 接收缓冲与结构体复用 `64KiB` 切片，提供原子幂等 `Close()` 与停机 `readWG.Wait()` 同步，彻底消除关热点或切网卡时的协程与套接字句柄滞留；捕获 `ENOBUFS` 时原位触发最高 `1 Hz` 限流 `DumpIf` 全量重同步而不杀连接，异常断开后按 `1s..30s` 指数退避自动重连；在 `full_init` 与热点接口 `migrate` 成功后当场补调 `m4Writer.tick`，消除最长 `60s`（Doze 下 `180s`）的首屏空白等待。
- **Fixed · 待机零唤醒省电与 60s 卡顿黑匣子现场保护 (`v6_blackbox_backup.go` + `v6_flow_scalpel.go` + `capture_record.go`)**: 将 `StartBlackboxFlightLoop` 改造为四档事件驱动状态机，在热点未开或零在线客户端且未开启抓包录制时彻底释放定时器实现零后台唤醒，同时将 `flowScalpelEngine` 空规则表期同步改为零唤醒挂起；零流量且无 RTT 突刺时提前短路跳过 `jsonCache` 检查与空白帧覆写，完整保住断流前 `300` 帧（`60s`）真实卡顿现场。
- **Added · 16KB 共享内存读端正式接通、只读邻居应急兜底与上行自愈闭环 (`core_hub_v6.go` + `neigh_readonly_fallback.go` + `dataplane_netlink.go` + `dataplane_tier_v6.go` + `./bin/device_detect.sh`)**: 在 `DpiShmBulkhead` 内启用 `shm.OpenReader` 无锁读取 `/data/local/hnc/run/shm_vector.bin`（`16384B` 双槽位 `seqcount_latch`）并在缺席或超期时平滑回退 `jsonCache`；严守 `v5.33` `m4_owner.go` 单一写盘铁律，在刷新回执超时或 `ACTIVE` 态下 `devices.json` 缺失/超 `45s` 陈旧时以 `2s` 冷却在内存中深拷贝合并只读内核邻居表（另为 `./bin/device_detect.sh` 新增只读 `live` 子命令）；补齐上行 `ifb0` 根队列报错补树自愈与 `reconcileMap` 漂移清空闭环。

## [6.1.0-alpha.1] - 2026-11-21

> **通道说明（内测通道 · 稳定版当前为 `v6.0.1`）**：本版本仅面向手动刷入验证全屋大扫除基线，自动更新广播文件（`update.json`）保持冻结在 `v6.0.1`，待 `v6.1.0` 正式封版后统一推送。

### v6.1.0 全量收尾工程第一阶段 · 净屋换牌与发布护栏加固版
- **Added · 语义化预发布通道门禁与零依赖发版护栏 (`bin/version_consistency_check.sh` + `bin/ci_preflight.sh` + `.github/workflows/build.yml`)**: 升级版本门禁与发版标签正则支持 `-alpha.N` / `-beta.N` / `-rc.N` 标准预发布后缀，锁定 `6009101~6009399` 前置 `versionCode` 走廊确保未来 `v6.1.0` 正式版平稳落位 `6010000` 零倒挂；新增预发布期 `update.json` 冻结强校验、`module.prop` BOM/CRLF 字节级检查与根目录 `*.TODO` 拦截，杜绝测试包误标 GitHub `Latest` 或误推给稳定版用户。
- **Added · 预发布连刷与回滚重刷 `.prev` 黄金快照保护及构建防伪水印 (`bin/hnc_rollback.sh` + `bin/hnc_runtime_sync.sh` + `webroot/*`)**: 重构 `rb_norm_vc` 十进制归一化（消除 POSIX 八进制算术陷阱与 6 位历史码误判），在 `alpha/beta/rc` 连续迭代及回滚后再刷修复包时全程锁住已验证正式版 `.prev` 镜像，回滚恢复升级为目录原子替换并同步备份 `module.prop`；设置页底部新增微晶 `[ALPHA]` 版本号 + `versionCode` + 构建日期防伪水印。
- **Fixed · 全仓错位版本号清零、DPI 零逃逸去重与 KSU/熄屏体验优化 (`webroot/*` + `bin/*` + `data/dpi_rules.d/*` + `./service.sh` + `README.md` + `LICENSE`)**: 打通 `bin/json_health_panel.sh` 与 `window.ksu.moduleInfo()` 让本机 KSU WebView 下的 `json-health.html` 实时显示真实版本；清理 `data/dpi_rules.d/` 跨包 37 处重复域名并通过 `_parent_rule_id` 挂靠保住 Steam 单应用限速/游戏封锁与抖音内横屏视频/直播归因，修复 `tencent_game_foreground_heartbeat` 单数 `suffix` 拼写缺陷与老用户升级 `auto_expand_blocklist.json` 幂等合并；修复 `main.js` 冷启动 `visibilitychange` 竞态与熄屏后台定时器唤醒；补齐 `GPL-3.0-only` 及内核 eBPF `GPL-2.0-only OR GPL-3.0-only` 正式许可证。

## [6.0.1] - 2026-11-20

### 跨 ROM 限速全矩阵兼容、匿名轮换 MAC 多维共振合并与微晶光感 WebUI 升级
- **Added · 跨芯片/跨 ROM 限速兼容兜底链 (`tc_manager.sh` + `hnc_offload_guard.sh` + `dataplane_netlink.go` + `iface_patterns.go`)**: 全链路支持 `ap_br_*` 桥接热点接口与 Wi-Fi 7 MLO 双频并发去重；新增 GKI 6.1/6.6 无 `ifb` 内核双栈 `ingress police` 每设备独立上行限速闭环、五级自适应低延迟叶子队列回退链（`fq_codel(5ms)` -> `fq_codel` -> `fq` -> `sfq` -> 按速率动态缩放 `pfifo(16..256)`），并覆盖联发科天玑 `MDDP`、高通 `SFE/ECM` 与三星 `DIT` 硬件转发旁路动态排障。
- **Added · 匿名轮换 MAC 多维协议栈共振与零丢配置迁移 (`mac_merge.go` + `mac_merge_action.go`)**: 针对 iOS 18+ Rotating Wi-Fi Address 与 Android 15+ 隐藏 DHCP 主机名重连场景，融合 DHCP Option 55 指纹栈、JA4 集合、专属小众应用特征与重连时间窗补偿，内置同家庭双胞胎同型号防误并守卫（Top-2 分差 `<12` 自动压回人工确认）与 `encdns.json` 原子迁移。
- **Changed · 5G-A 多载波射频感知与微晶光感四主题界面 (`signal_monitor.go` + `webroot/*`)**: 支持 `NR_ADVANCED` `5G-A` 标识、3GPP NR-ARFCN/EARFCN 反推频段与中国移动×广电共建共享识别；升级 Google A2UI 1.0 风格 120fps 纯黑 OLED/液态微晶双栖渲染、离线设备对齐占位点与克制微晶按钮视觉体系；修复 `fpStore.attribute` 规则库与指纹归因优先级回归断言。

## [6.0.0] - 2026-11-19

### HNC v6.0.0 · Vector 零开销架构重塑与五大王牌战术舱正式版
- **Added · 三级自适应零派生限速引擎 (`dataplane_tier_v6.go` + `hnc_clsact.bpf.c`)**: 构建 `Tier 1 (clsact eBPF EDT + sch_fq)` -> `Tier 2 (Go 常驻 AF_NETLINK RTNetlink + HTB/FQ-CoDel)` -> `Tier 3 (tc -batch + iptables-restore --noflush)` 自动探测与热切换流水线；补齐 `dev_stats_map` 每设备槽位高速计数、上行入站游戏/语音预提权、M8 原生 `1:9001+` 单应用限速子树、`1:a0XX` 延迟联动动态三档 QoS（`50/35/15` <-> `70/20/10`）、`1:fffe` `2.5Gbps` 局域网互传免限速直通快车道与五处 `tc_action.lock` 原子互斥锁统一。
- **Added · 16KB 页对齐双槽 `seqcount_latch` 共享内存与 Go 1.27 `json/v2` 流式引擎 (`shm/seqlock.go` + `json_v2_codec.go`)**: `/data/local/hnc/run` 开机自动挂载 `32M tmpfs` 实现手机 UFS 闪存零擦写损耗；`hnc_dpid` 与 `hnc_httpd` 通过 16KB 对齐 `mmap` 双槽序列锁实现微秒级无锁状态同步，保留明文 `data/rules.json` 并新增 `GET /api/v6/diag_dump` 可读诊断快照。
- **Added · 四舱壁防连坐 `HNC Core` 中枢 (`core_hub_v6.go`)**: 新增 `GET /api/vector_sync`（`atomic.Pointer[WorldSnapshot]` `<50ns` 无锁读取）与 `Dataplane` / `DpiShm` / `AndroidBridge` / `Storage` 四大有界熔断隔离舱壁（`Setpgid` 2 秒进程组连根超杀 + 连续超时 45 秒半开熔断 + `CLOCK_BOOTTIME` 单调时钟看门狗耦合），彻底根除 `dumpsys` 同步阻塞、6.5 万行 `nf_conntrack` 全表扫描与 `offload_sched` 30 秒空转唤醒隐患。
- **Added · 五大王牌新功能与截图全量特性集**:
  - **`LeakGuard` 明文隐私安检 (`/api/leakguard/*`)**: 全端口 TCP 明文 HTTP 首包非阻塞嗅探 + URL/Gzip 解码 + Go 1.27 `jsontext.Decoder` 12 层深层 `POST` JSON 键值扫描 + Luhn 实证 IMEI/手机号/带正负号经纬度/MAC 完整原文取证、锁屏半脱敏通知与域名+IP 双栈一键封禁。
  - **`Vector Express` 救护车零排队护航 (`/api/v6/express`)**: 跨设备 `prio 0` (`fq_codel target 2ms`) 游戏/会议微秒级优先转发，并发目的 IP 阈值精准防 P2P/BT 伪装。
  - **`UpdateLeash` 后台更新温柔拴绳 (`/api/v6/update_leash` + `96-system-updates-v6.json`)**: `200 MB` 满速免死缓冲池保障常规补丁秒下，超额 Windows/Apple/Steam 巨量后台更新自动平滑收束至 `1500 Kbps`。
  - **`FlowScalpel` 五元组连接手术台 (`/api/v6/scalpel/*`)**: 实时透视五元组连接，纯 Go `AF_NETLINK` `IPCTNL_MSG_CT_DELETE` 免断网单流秒斩 + 5 秒自毁精准 `RST`/`ICMP` 阻断 + 可选 15 分钟四元组冻结。
  - **`ThermoCruise` 电芯温控巡航 (`/api/v6/thermo`)**: `<50µs` 直读内核 `sysfs` 电芯温度与电量，`3.0°C` 施密特回差防抖，支持外接快充与游戏护航双豁免。
  - **200ms 卡顿黑匣子 (`/api/v6/blackbox`)、Wi-Fi 7 MLO / USB 多口并管与 `tun0` 防环路守卫 (`/api/v6/multi_iface`)、抗后量子分片 QUIC 重组与抗 TLS 1.3 ECH 四维盲态推断 (`ech_blind.go`)、纯 `epoll` 零轮询抓包 (`rawsocket.go`) 及整机配置 SHA256 一键备份恢复 (`/api/backup`)**。

## [5.40.3] - 2026-11-19

### 全仓 NDK r30 Clang C11 `-Werror` 深度清障与双架构打包全链路核验
- **Fixed · 根治 `Build hnc_tc_ingress (C)` 及全部下游 C 守护进程编译红叉**: 移除 `hnc_tc_ingress.c` 中将含柔性数组成员的 `struct tc_u32_sel` 嵌入外层结构体的 GNU 扩展写法（消除 NDK r30 Clang `-Werror,-Wgnu-variable-sized-type-not-at-end` 致命报错），改用严格对齐的纯 ISO C11 字节缓冲区；为 `hnc_tc_ingress.c`、`platform.c`、`mdns_resolve.c`、`hnc_ipc.c` 补齐 Android Bionic 标准头 `<strings.h>` / `<sys/time.h>`，将全部可变参日志宏与 Netlink 消息遍历统一收敛至零扩展、零符号比较警告的纯 C11 实现。
- **Fixed · 双架构成品包门禁加固**: 将 `artifact_sanity_check.sh` 对 `hnc_dpid` 与 `hnc_httpd` 的标识校验统一升级为原始字节直接匹配，确保 `arm64-v8a` 与 `armeabi-v7a` 全流程自动发版一次全绿。

## [5.40.2] - 2026-11-19

### GitHub Actions Go 1.27 编译门禁根治与 RMX5010 P0 护栏补强
- **Fixed · 根治 `Build hnc_httpd (Go)` 红叉**: 修复 Go 1.27 `arm64` 编译器将纯等值比较字符串（`dataplane_verify_run`）内联折叠为 `MOVZ`/`MOVK` 移位立即数导致构建后 `.rodata` 字面量门禁误报退出的问题；将 `GOFLAGS` 恢复为 `-mod=mod`，补齐 `CGO_ENABLED=0` 失败自动回退 NDK r30 `aarch64-linux-android28-clang`（16KB 页对齐）双保险，并将二进制符号门禁统一升级为原始字节直接核验。
- **Fixed · 单应用限速与三档 QoS 在 `POSTROUTING` 的标记持久化顺序**: 将 `HNC_APP_LIMIT_DOWN` 与 `HNC_APP_QOS` 插入至 `mangle/POSTROUTING` 的 `HNC_SAVE` 之前，确保 `[31:24]` 应用槽位与 QoS 档位完整写入 `CONNMARK`，避免被尾部 `HNC_EGRESS_FIX` 还原冲刷清零。
- **Fixed · `hnc_httpd` 单实例排他文件锁与看门狗稳定性修复**: 启动期对 `run/httpd.lock` 加非阻塞 `flock` 排他锁杜绝双实例抢占 `:8443`；修复 `hnc_watchdog` 超时取消时 `cmd.Process` 空指针风险并对齐 `watchdog_passive.marker` 状态文件名。

## [5.40.1] - 2026-11-19

### 真机实证实锤修复 (realme RMX5010 / SM8750 / Android 16 / KernelSU) & CI 全绿加固
- **CI `Build hnc_httpd (Go)` 与 Go 1.27 链接器兼容修复**: 为全部 `go build` 增加 `-buildvcs=false -trimpath` 并默认采用 `-mod=readonly`；修复 Go 1.26/1.27 将 `.gopclntab` 移出 `relro` 后裸 `strings` 默认 `--data` 漏扫导致的构建门禁误判，统一改用 `strings -a` 校验真实路由与动作字面量。
- **回退 C/eBPF 危险编译选项**: 恢复 `daemon/clsact_ctl/build.sh` 显式小端 `-target bpfel`，移除 `daemon/hotspotd/build.sh` 的 `-Wl,--allow-multiple-definition`，全线恢复 `-Werror` 零警告严格编译。
- **根治新旧双模块并存打架 (`hotspot_net_ctl` vs 历史 `hotspot_network_control`)**: 安装期 (`customize.sh`) 与启动期 (`post-fs-data.sh` / `service.sh`) 自动检测并禁用/标记清理残留 `hotspot_network_control` 旧模块，按 `/proc/<pid>/cmdline` 精确清理抢占 `:8443` 的重复 `hnc_httpd` 与残留 `sentinel`，并将 20+ 处硬编码模块路径统一收敛至 `hotspot_net_ctl` 优先、旧目录安全回退。
- **ColorOS 16 / Android 16 策略路由与 `bw_mangle_POSTROUTING` 护栏**: 将 `HNC_RESTORE` 从 `mangle/PREROUTING` 移至 `mangle/FORWARD` 首部，新增 `HNC_PREROUTE_GUARD` 在进入 `ip rule` 前剥离 `[19:16]` 位防止误触 `10000` / `20000` 策略路由规则导致下行掉入 `32000: unreachable`；在 `mangle/POSTROUTING` 尾部追加 `HNC_EGRESS_FIX` (`! -o rmnet+`) 自动修复 `bw_mangle_POSTROUTING` 对第 20 位 (`0x00100000`) 的清零且不触碰高通 5G QMI 标记。
- **补齐 `bin/pair_gen.sh url` 免密配对链接子命令**: 完整对齐 `action.sh` 调用契约，输出一次性 `/pair?prefill=<PIN>` 本地免密地址。

## [5.40.0] - 2026-11-19

### 工具链与运行时现代化升级（T1：Go 1.27 + Android NDK r30 LTS）
- **双守护进程全面跃迁至 Go 1.27**：同步升级 `daemon/hnc_httpd` 与 `src/dpid` 工具链至 Go 1.27，默认启用 **Green Tea GC** 低延迟垃圾回收器、原生 **Swiss Tables** 高密度 Map、默认 **`encoding/json` v2** 高吞吐序列化引擎与 `<80B` 小对象快速分配器，显著降低热点高并发连接下的 CPU 抖动与常驻内存开销。
- **按需协程泄漏诊断与 `pidfd` 看门狗**：接入 Go 1.27 原生 `runtime/pprof` **`goroutineleak`** 零闲置开销按需阻塞协程扫描能力，并将子进程守护升级为 Linux **`pidfd`** 内核文件描述符级看门狗，彻底消除传统 PID 轮询复用竞态。
- **Android NDK r30 LTS 与 16KB 内存页原生对齐**：C11/eBPF 数据面组件全面升级至 **Android NDK r30 LTS**，统一 `API 28` 编译目标并默认开启 **16KB 页对齐**（`-Wl,-z,max-page-size=16384`），无缝兼容 Android 15/16 新一代 16KB 页大小旗舰内核，保持纯正 `Go + C11/eBPF` 高内聚双栈架构。

### Android 13–16 真机数据面限速 9 项根因根治（T2）
- **32 位 `skb->mark` 正交高位掩码保护**：重构防火墙与流量控制标记位域，设备级正交标记统一采用 `0x00800000 | (mid << 16)` 配合高位掩码 `0xffff0000`（`--set-xmark` / `--nfmask` / `--ctmask` 及 `tc fw` 掩码匹配），100% 完整保留低 16 位 `0x0000ffff` 给 Android `netd` `netId` 策略路由，根治开启限速后策略路由失效或断流问题。
- **单应用 HTB 子类层级归位**：将单应用限速 HTB 子类（`1:9001..`）父节点由根类 `1:1`（`1000mbit`）修正挂载至所属客户端设备类 `1:<cid>` 名下，确保单应用分流带宽严格受限于该终端总速率上限。
- **eBPF `clsact` 着色返回码修正**：`hnc_clsact.bpf.c` 完成数据包标记后统一返回 `TC_ACT_UNSPEC (-1)` 替代原先提前放行的 `TC_ACT_OK`，确保后续 `prio 2` 的 `ifb0` 镜像重定向与 `tc police` 过滤器完整串联执行。
- **双栈 L2/L3 着色与 `ifb0` 解耦**：将 `mac_mark_map` 与 `ip_mark_map` 的双栈 `clsact` 着色挂载与 `ifb0` 状态解耦，严格隔离 `prio 1`（eBPF 着色）与 `prio 2`（`mirred` 重定向 / `police` 限速）过滤链优先级。
- **GRO 安全双栈 `tc police` 兜底整形**：为 IPv4/IPv6 双栈 `tc police` 兜底整形器统一配置 `burst >= 64KB`（默认 `128KB`），彻底消除 GRO/GSO 大包聚合场景下的突发误丢包与测速锯齿。
- **`T+0` 零延迟硬件卸载全链路无崩溃压制**：设备纳入限速管控瞬间同步预置 `tether_limit_map=0`、动态跨版本驱逐 `tether_downstream4_map` / `tether_downstream6_map` 存量加速表项、置位 `tether_offload_disabled=1`，并无内核崩溃风险地联动压制高通 **Qualcomm IPA/ECM** 与联发科 **MediaTek MDDP+HNAT** 硬件快径旁路。
- **双栈 QUIC（UDP 443）防逃逸管控**：限速与阻断策略同步覆盖 IPv4/IPv6 双栈 `UDP 443`（HTTP/3 QUIC）流量，封堵客户端通过 IPv6 QUIC 绕过整形队列的旁路通道。
- **设备专属 HTB 类内三档 `fq_codel` 应用 QoS 共存**：重构 `apply_app_qos` 叶子队列编排，使实时对战/语音（EF-P1）、交互视频（AF-P2）与后台下载（Bulk-P3）三档 `fq_codel` 队列在每台受控设备的 HTB 类内协同运作。
- **新增 `/api/dataplane_verify` 真机内核计数器闭环自检**：优先通过纯 Go 原生 RTNetlink（`RTM_GETTCLASS`）实时读取下行热点口与上行 `ifb0` 全部 HTB 队列字节增量、`overlimits`/`drops`、BPF Map 挂载状态与硬件卸载压制标志，实现零盲猜四态智能根因判定。

### 控制面极速收敛与原子配置持久化（T3）
- **Go 原生 RTNetlink `tc` + 双栈 `iptables-restore --noflush`（`<80ms`）**：废弃高频外部 `tc` / `iptables` 逐条子进程派生，改由纯 Go 原生 RTNetlink 套接字直驱内核队列，配合 `iptables-restore --noflush` 与 `ip6tables-restore --noflush` 单次原子提交，WebUI 限速生效延迟稳定收敛至 `<80ms`。
- **进程内加锁原子配置存储**：`hnc_httpd` 配置读写升级为进程内互斥锁保护与临时文件 `fsync + rename` 原子持久化，彻底杜绝高并发请求下的 JSON 截断或配置损坏。

### WebUI 数据面真机核验面板与双架构仿真门禁（T4）
- **「数据面真机命中核验」面板与逐设备计数器抽屉**：在设置页诊断区与自检报告弹层新增可视化核验面板与逐设备计数器抽屉，直观展示受控设备正交 `MarkHex`（`0x00800000 | (mid << 16)`）、上下行 HTB 字节增量、单应用子类命中明细及按需 Go 1.27 `goroutineleak` 协程泄漏扫描，全量采用 `24×24` `stroke-width="1.85"` 双层光学纯矢量 SVG。
- **`fake_api.js` 100% 契约同步与双架构 CI 门禁**：`tools/ui_mock/fake_api.js` 完整对齐 `/api/dataplane_verify` 与 `dataplane_verify_run` 动态计数器仿真，`arm64-v8a` / `armeabi-v7a` 双架构 CI 构建与浅/深双色前端巡检门禁全量同步至 `v5.40.0`（`versionCode=5400000`）。

---

## [5.38.0] - 2026-11-18

- **「应用」与「分析」前后端高内聚重构**：将「本机真值常驻自训工作台」迁入「分析 → DPI 与自训」，并将分散在 3 个页面的新发现应用、飞轮候选、未识别域名纠错与规则包合并为「应用 → 应用规则中心」，配套新增 `/api/apps_overview`、`/api/rules_hub`、`/api/dpi_cockpit` 聚合接口。
- **双 SIM 套餐卡片内一键直改与智能对账升级**：在「本月流量」每张 SIM 卡行内提供套餐容量、计费日与掌厅校准锚点一键直编；在 `auto` 模式下检测到高通 IPA / 联发科 MDDP 硬件加速漏计或半途安装时自动采用系统 `NetworkStatsService` 权威值。
- **热点本机 5G / Wi-Fi 信号实时感知 (`signal_monitor.go`)**：零唤醒读取 `dumpsys telephony.registry` (`5G SA/NSA RSRP/SINR`) 与 `cmd wifi status`，联动 `5G Autorate` 弱信号动态预收口与跨制式切换 `BaseRTT` 重锚定，并在顶栏实时展示信号胶囊与四象限卡顿诊断。
- **零样本 / 极少样本新一代不解密 DPI**：新增去瞬态扩展 `TLSFP` + `QUICGeom` 几何特征、8 跳 DNS CNAME 专属 CDN 回溯、120ms 门控时间因果突发传播引擎 (`CausalBurstEngine`) 以及 `K>=1` 少样本 IDF-Jaccard + SPLT 原型匹配器 (`PrototypeStore`)。
- **交互与数据面体验根治**：实现液态玻璃底栏按压膨胀放大折射滑块；根治展开设备卡片自动乱滑并将 9 块面板减负为 3-Tab 抽屉；移除陌生随机 MAC 默认限速/默认隔离护栏；全套统一为 `24×24` `1.85px` 双层光学纯矢量 SVG；补齐无 IFB 机型 IPv6 上行 `police` 限速与限速即刻 `v6_sync`。

---

## [5.37.0] - 2026-11-18

- **架构性能与自适应控制面大升级**：引入 `5G Autorate` 零主动探测缓冲膨胀抑制引擎（被动读取 `conntrack` TCP RTT + `tc_manager.sh global_shaper_tune` 无丢包热调速），将双栈 `apply_app_limits.sh` 升级为 `iptables-restore --noflush` 原子批处理，并将 `dpid` 80ms 轮询升级为 Linux `inotify` 零轮询唤醒。
- **ECH / 纯 IPv6 加密流量蒸馏与识别闭环**：新增 `fp_distill_splt.go` 自适应个人指纹蒸馏与 `dpi_fp_compiled.json` 编译指纹热加载，打通 ECH 遮蔽场景下的应用识别与归因。

---

## [5.36.0] - 2026-11-18

**全栈精雕正式版 · 纯正双层次矢量 SVG 图标回归 + 无界微晶自定义壁纸与烟熏水滴悬浮底栏 + 四大主题专属 120fps 物理动效 + 全栈 10 路交叉审计与 GitHub Actions 全绿闭环**。

### Changed

- **回退全部 3D 位图图标，全面回归 Apple SF Symbols / Lucide 双层次纯矢量内联 SVG（`webroot/js/core.js`、`devices.js`、`apps.js`、`stats.js`、`settings.js`、`sheets.js`、`webroot/index.html`）**：
  - 彻底移除 `v5.35.0` 的 Base64 WebP 3D 图标字典（消除 ~70 KB 位图体积及展开设备卡 Bento 磁贴大图压字重叠），零外部字体、零位图、零手机原生 Emoji；
  - 重绘 8 类设备终端双层次矢量图标（`devSvg`）、4 枚控制中心 Bento 语义磁贴图标（`bentoSvg`，严格锁定 `32x32` `.cc-orb` + `17x17` SVG 黄金比例）、光学色散棱镜徽章（`studioSvg`）及 15 枚状态微图标（`uiSvg`）。
- **无界微晶壁纸光学栈与烟熏水滴悬浮底栏重构（`webroot/index.html`、`webroot/js/fx.js`、`webroot/js/main.js`）**：
  - 消灭自定义壁纸下 `.glass::before` `1.25px` 粉笔白外圈与 `--lg-rim` `0.5px` 亮白描边，改用 `180deg` 顶部微晶受光边缘（`rgba(255,255,255,.22 -> 0)`）自然融入风景壁纸；
  - 默认切换为无界原生透字排版（`adaptive`），通过 `24x36` Canvas 上/中/下三区独立明暗采样（`data-wp-top` / `data-wp-tone` / `data-wp-bot` 持久化至 `hnc6.wp_tones`），彻底消除「设备」「已更新·刚刚」「设备列表」上的纯白/纯蓝膏药底条；
  - 为 `Hyalite` 新增壁纸专属低亮边参数 `LG_OPTS_WP`（`rim: .34, edge: .16`）并改为 `detach + attach` 真重绑，解绑 `#lens` 嵌套 `Hyalite`，将 `#tabbar` 重塑为深色烟熏微晶胶囊、`#lens` 重塑为无白芯冰青色水滴光晕，并隐藏壁纸态底部 `body::after` 灰白雾带。
- **四大视觉模式（液态玻璃 / 经典毛玻璃 / 极简默认 / 赛博霓虹）专属 120fps 物理与动效编排（`webroot/js/fx.js`、`main.js`、`sheets.js`、`webroot/index.html`）**：
  - 锁定 `.page` 静止容器根除切页水平偏移与 Chromium Backdrop-Root `backdrop-filter` 闪烁；
  - 实装 6 子步辛欧拉积分底栏透镜弹簧、可打断底部抽屉手势速度继承弹簧、单段水滴流变开关与各主题差异化物理阻尼。

### Fixed

- **Go 守护进程 `hnc_httpd` 与 `dpid` 联调闭环修复（`daemon/hnc_httpd/*.go`、`src/dpid/**/*.go`）**：
  - 补齐 `fpEntry` / `startupApp` 个人快速蒸馏持久化字段与 `buildStartupModel` 快速可用门控，修复 `flow_cls.go` / `self_studio.go` 结构字段引用、`fcPoolAdd` 容量上限与 `studioLeaseGen` 省电租约还原，将自训练工作台动作移出全局 `actionMu`；
  - `dpid` 新增 80ms `self_studio.poke` 即时唤醒通道（同步刷新 `/proc/net` 采样、`LabelSamplesWriter.FlushNow` 与子域扩充），加固 `FIN_WAIT*`/`CLOSE` `uid=0` 防覆盖、RFC 8215 `64:ff9b:1::/48` 本地 NAT64 前缀折叠、多网卡 `SrcMAC` TLS 重组隔离与无锁 QUIC Initial 密钥派生；
  - 同步 `classify_test.go`、`rule_attach_test.go`、`rules_bucket_test.go`、`app_qos_test.go`、`shared_infra.go`、`fg_model.go` 与 `security_v522_test.go` 单测契约，补齐双栈 `ip6tables HNC_STATS` 对账/健康检查及 `/api/json_health` 端点。
- **C/eBPF 与 Shell 双栈数据面硬化（`daemon/hotspotd/`、`daemon/clsact_ctl/`、`bin/*.sh`、`.github/workflows/build.yml`）**：
  - 修复 `mdns_resolve` 编译链接缺失、32 位 `armeabi-v7a` 单调时钟微秒溢出、`hotspotd` FD 泄漏与 5s 退出阻塞、`clsact_ctl` `NLM_F_REPLACE` 原子热更新与独立 `tc_egress` 挂载、16KB 页大小对齐及 `hnc_clsact.bpf.c` 双层 VLAN / IPv6 扩展头 NDP 放行；
  - 修复 `apply_app_limits.sh` / `apply_app_qos.sh` 临时 IPv6 退化清场、`--set-xmark` 位掩码保护、`cleanup.sh` 孤儿进程回收、`stats_rollup.sh` `mawk` 兼容正则及 GitHub Actions `libbpf v1.4.7` 自动兜底拉取。


## [5.35.0] - 2026-11-18

### WebUI 光学液态玻璃与交互体验重构
- **修复自定义壁纸下液态玻璃退化为实心白块 (Issue #1)**：清理旧版首帧探针静默落盘的 `hnc6.lowfx`，修复 `:root[data-has-wp="1"]` 根透明选择器与 `.dev` `content-visibility: auto` 背景采样阻断，下调四层浅白雾膜叠乘不透明度，补齐 `prefers-color-scheme: dark` 自动深色黑曜玻璃，并新增「液态玻璃（光学折射）/ 经典毛玻璃（均匀柔雾）」实时切换开关。
- **修复底栏点击页面漂移、滑块越界与底部遮挡漏字 (Issue #2)**：移除切页时对 `.page` 的水平 `translate3d` 位移，改为原地纯透明度叠化；重写亚像素 `tabGeom()` 与 8px 点按防抖死区 + 临界阻尼弹簧，根治窄屏第 4 个标签「设置」右侧溢出；将页面底部安全内边距提升至 `148px` 并挂载 `body::after` 防漏字柔雾护盾。
- **全面清除手机原生 Emoji 并换装 3D 光学玻璃图标**：清除全部 JS 视图与 `changelog.html` 中的原生 Emoji，内置 13 枚定制 3D 磨砂折射光学玻璃图标（8 类终端设备 + 4 枚控制中心 Bento 磁贴 + 1 枚 DPI 光学棱镜徽章）与双色调矢量微图标。

### 本机真值采集与零数据集 DPI 自训练飞轮 (`self_studio` + `fp_distill`)
- **上线「本机真值采集与 DPI 自训练工作台」**：支持一键开启 Wi-Fi + 5G 蜂窝双路本机真值采集、15 分钟自动停表省电护航、秒级个人指纹蒸馏（`DistillPersonalNow` 5 层防 WebView/Cronet 污染防护，支持 3~6 条样本极速收敛）、贝叶斯流分类器在线重训（`TriggerFlowClsRetrain`）及个人 `rulepack.json` 导出。
- **本机内核 UID 归因升级 (`self_attrib.go`)**：新增 RFC 6052/6877 `64:ff9b::/96` 464XLAT NAT64 地址折叠、`/proc/net/tcp*` `TIME_WAIT` (`06` 态 `uid=0`) 过滤防覆盖，以及 Android 多用户/双开分身 `uid % 100000` 与 SDK 沙箱包名还原；扩充 60+ 公共 CDN 与第三方广告/推送/风控 SDK 域名防误晋级名单。

### 双栈数据面与控制面加固
- **双栈流量统计与加密 DNS 完善**：`iptables_manager.sh` 新增 `ip6tables -t mangle HNC_STATS` 双栈客户端流量统计闭环；`connblock_sync.sh` 补齐 `udp/853` (DoQ) 快速 `icmp-port-unreachable` 回退；`cleanup.sh` 与 `hnc_offload_guard.sh` 完善双栈应用限速/QoS 子链无残留清场与 `clsact` 双向健康巡检。

---

## [5.34.0] - 2026-11-18

**架构大版本 · 全链路 IPv6 双栈限速/QoS/eBPF 闭环 + 下一代加密流量 DPI 与多模态前台活跃应用识别引擎**。本版本彻底打通国内 5G 热点 SLAAC / RFC 4941 临时 IPv6 地址下的应用级限速、三档应用感知 QoS 与 `clsact` 双向硬件加速防穿透，并将前台识别从「10 秒字节差分猜测」全面升级为融合 **客户端上行原生 DSCP 侧信道、亚秒级人类触控因果律、主屏焦点/伴随通话双轨因子解耦、连接坍塌秒级退场、威布尔半马尔可夫驻留模型、锁屏休眠保护与后 ECH / 纯 UDP 实时签名** 的新一代引擎。

### Added

- **全链路 IPv6 双栈数据面闭环（`apply_app_limits.sh`、`app_qos.go`、`apply_app_qos.sh`、`hnc_clsact.bpf.c`、`clsact_ctl`、`connblock_sync.sh`）**：
  - **应用级双栈限速（`bin/apply_app_limits.sh`）**：实施 32 位 `ctmark` 正交位域分区，在 `mangle/FORWARD` 按客户端源 MAC 将客户端槽位号写入 `ctmark[31:24]`（与设备级 `0x00ffffff` 完全正交），在 `mangle/POSTROUTING`（`HNC_SAVE` 之后）采用 `connmark + ip -6 neigh` 二级 `-g` 子链对远端 IPv4/IPv6 应用地址打标 `0x900000+i`（彻底无视 RFC 4941 临时 IPv6 地址轮换，且绝不污染设备级 `CONNMARK`）；`tc` 过滤器升级为 `protocol all prio 2`（含旧 `prio 200` 多协议清理与回退保护）。
  - **应用感知三档分流双栈支持（`app_qos.go` + `apply_app_qos.sh`）**：移除 `To4() == nil` 纯 IPv4 过滤，拆分为 IPv4（800 条）+ IPv6（800 条）独立配额池；新增 `HNC_APP_QOS_MARK` 为「未开设备总限速、仅开应用分流」的设备自动补齐 `0x800000+mid` 标记，在 `POSTROUTING` 首行过滤 `! -o $IFACE` 并按 `0x9fffff` 位掩码无地址依赖匹配双栈下行包。
  - **双向双栈 `clsact` eBPF 防穿透（`hnc_clsact.bpf.c` + `clsact_ctl/main.c` + `hnc_clsact_sync.sh`）**：保留 `ip_mark_map` 向后兼容，新增 8 字节对齐 `mac_mark_map` 匹配 `ETH_P_IP` 与 `ETH_P_IPV6`；新增 `SEC("tc_egress")` 热点出方向兜底程序，专门拦截 Android AOSP `tether6` eBPF 从 `rmnet_dataX` 直接 `bpf_redirect` 绕过 `ip6tables HNC_RESTORE` 的下行加速包；`clsact_ctl` 升级支持双 Map 重定位、双向挂载与 `<mac|ip>` 两阶段陈旧键清扫。
  - **连接阻断双栈加固（`bin/connblock_sync.sh`）**：为 `ip6tables REJECT` 补齐 `DROP` 自动降级（兼容无 `ip6t_REJECT` 裁剪内核），新增 `UDP/853`（DNS-over-QUIC）阻断，解耦 v4/v6 `xt_string` 探测。
- **客户端上行原生 DSCP 侧信道与反欺骗护栏（`capture/parse.go`、`output/microburst.go`、`fg_model.go`）**：提取第一跳尚未被运营商漂白的 `IPv4 TOS` 与 `IPv6 Traffic Class` 高 6 位 `DSCP`（剥离 `CS6/CS7` 路由控制码点），识别 Apple `NET_SERVICE_TYPE_BK` / Scavenger 后台流（`CS1=8` / `LE=1`，触发 `-28` 分降权与 `<=14` 分硬封顶，确保 iCloud 备份或系统更新绝不抢前台）与 WebRTC/VoIP/游戏实时流（`EF=46` / `VA=44` / `NQB=45` / `AF4x` / `CS4`，附带单流上行速率与并发连接数 P2P 防伪校验）。
- **亚秒级人类触控因果律与微突发动力学（`output/microburst.go`、`fg_model.go`、`fg_engagement.go`）**：在 `dpid` 内为每个 `(ClientMAC, AppID)` 引入常数内存 `MicroBurstTracker` 与 256 槽 `PendingDNSRing`，实时度量经载荷确认的 `DNS Response -> Connect (<=150ms)` 紧耦合脉冲（含 250ms 手指生理不应期折叠）、4 态请求-响应因果回合（含微信纯文字轻量回合 `LightTurns`）、Finch 指数加权在线 Welford 变异系数 $CV$、8 档对数倍频程间隔熵及一阶/二阶周期定时器锁（精准压制 15s/30s/60s 及双脉冲后台轮询）。
- **双层正交伴随轨解耦、连接坍塌秒级快退与威布尔半马尔可夫模型（`fg_model.go`、`fg_hmm.go`、`app_usage.go`）**：
  - 新增 `Companion` 伴随音视频槽位（实时语音通话 `call` 与低交互后台音乐 `audio`），解决「边打微信语音/听歌边刷淘宝」时主屏焦点来回跳变问题；
  - 捕获 `conntrack` 关闭态跃迁（`CLOSE/FIN_WAIT/TIME_WAIT`）与 `dpid` `TH_FIN/TH_RST` 连接坍塌潮（$
ho_{	ext{close}} \ge 0.70$），上滑划掉应用后秒级退出前台，同时凭 `playBufSec` 虚拟播放缓冲免疫 ABR 视频分片静默间隙；
  - 将 `fg_hmm.go` 升级为类别自适应威布尔生存风险率半马尔可夫核（短视频/游戏递减风险率抗干扰，工具/商店递增风险率快退）；
  - 新增零主动探测三态亮灭屏感知（`active` 亮屏交互 / `idle_audio` 息屏伴随 / `doze` 锁屏休眠 + APNs/FCM 推送唤醒识别），锁屏期间硬锁前台时间线。
- **后 ECH 跨层反解与 RFC 9443 纯 UDP 实时协议签名（`capture/parse.go`、`capture/udp_sig.go`）**：深度解析 DNS Type 65（`HTTPS/SVCB`）中的 `ech config_id`、`alpn` 与非标端口，在 `cloudflare-ech.com` 遮蔽下自动跨层还原真实请求域名并写入 `ip_app_map`；新增零分配单端口 UDP 签名检测器，精准识别 `STUN`（`0x2112A442`）、`DTLS-SRTP`、`WireGuard` 与手游 `KCP` 帧同步流。
- **热点外部设备无真值自检与前端可解释意图胶囊（`dpi_sidechan.go`、`devices.js`、`settings.js`）**：新增跨模态冲突率、Happy Eyeballs 双栈一致率与 **IPv6 应用限速逃逸实时告警**；设备卡新增亮灭屏呼吸点、可解释证据微徽章（`DSCP实时标` / `秒级紧耦合` / `触控微突发`）、伴随通话胶囊与 `4px` IPv4/IPv6 双栈实时比例条。

## [5.33.1] - 2026-11-18

**正式封版 · 全新 v11 WebUI 合入主树 + 前后端契约全量对齐 + 8 路蜂群全栈底层深挖修复**。本版本将新版光学液态玻璃与蓝灰赛博机能界面、无光晕自定义壁纸引擎、纯数字精准限速面板及前端公共 CDN 自动识别完整回迁至模块化 `webroot/`，全面打通前后端悬空路由与动作契约，并一次性合入针对 Go 控制面/DPI、C 裸 Netlink 守护进程、tc eBPF 字节码与 Shell 数据面的全量修复与防御性代码瘦身。

### Added

- **自定义背景壁纸与无光晕字色可读性引擎（`webroot/`）**：新增多款高折射内置 SVG 壁纸（深海极光、蓝灰矩阵、暗夜流光、冰川晨雾等）、本地图片自动压缩导入与自定义图片 URL，支持壁纸景深模糊度与护眼暗角调节；彻底废除刺眼的白边发光 `text-shadow`，提供「微磨砂玻璃胶囊托底（零发光光晕）」与「Canvas 采样智能感知壁纸明暗反转字色」双模式。
- **蓝灰「赛博机能（`cyber`）」主题与升级版 iOS 27「液态玻璃（`liquid`）」**：新增低饱和度冷调蓝灰机能主题（支持浅色/深色自适应），升级液态玻璃顶栏滚动动态折射、晶莹水滴开关回弹、分段滑块水银拉伸形变与设备卡状态驱动边缘导光（在线 / 高吞吐 / 限速整形 / 已封锁）。
- **前端零延迟公共 CDN / 云底座自动识别徽标与一键过滤**：内置 50+ 国内外多租户公共 CDN、云存储与系统连接探针后缀特征库，在 DPI 未知域名发现与规则列表纯前端实时标注「公共 CDN / 云底座」徽标，支持一键隐藏公共基础设施噪声，防止误绑单应用引发连坐误封。
- **前后端完整接线补齐（`/api/whoami`、`/api/power`、`/api/dns/log`、`auth_required_set`、`log_redact`）**：
  - 在设置页「远程访问」卡片新增「远程访问需 PIN 配对鉴权（`auth_required_set`）」开关，并接入 `GET /api/whoami` 按真实登录会话渲染带标签的「退出登录」按钮；
  - 在「运行状态」接入 `GET /api/power`「守护进程功耗自测」折叠卡，支持查看 5 大守护进程 5 分钟 CPU%、每分钟唤醒次数、RSS 内存与一键即时采样；
  - 在「DNS 接管」折叠卡新增「日志隐私脱敏（`log_redact`）」开关与「查看最近 DNS 查询明细（`GET /api/dns/log`）」抽屉面板；
  - 在 `tools/ui_mock/fake_api.js` 全量补齐 `capture_record`、`capture_record_stop`、`clsact_repair`、`dpi_eval_clear`、`dpi_rulepack_clear`、`sim_clear`、`sim_device_del` 等 7 个动作及上述 3 条 GET 路由模拟数据。

### Changed

- **纯数字精准带宽限速面板 + 3 格控制中心 Bento 磁贴（`webroot/js/devices.js`）**：移除易滚动误触和跳变闪烁的滑动条与预设胶囊，改为上下行独立纯数字输入卡（实时换算 `≈ Mbps` 等效带宽、支持一键清空与回车下发），顶部配备「低延迟优先（SQM）」「应用级分流（App QoS）」「白名单豁免」三格快捷磁贴。
- **顶部双通道流光速率曲线与设置页四级卡片折叠（`webroot/js/settings.js`、`main.js`）**：设备页顶部座舱升级为下行（RX）+ 上行（TX）双通道三次贝塞尔曲线；设置页重构为「全部 / 常用 / 进阶 / 诊断」四级筛选、12 张独立可折叠卡片与实时关键词搜索；DPI 页设备图标统一收敛为精致 18px 线性矢量 SVG。
- **设备限速模板原子动作对齐与慢动作超时放宽（`devices.js`、`core.js`）**：`applyTemplate` 对真实设备优先调用后端 `template_apply` 原子审计动作；`api.action` 对 `debug_bundle`、`cleanup_all`、`dpi_rules_update`、`capture_record`、`selfcheck_run` 5 类慢动作自动放宽超时至 35 秒，消除前端 12 秒假超时报错。

### Fixed

- **设备发现状态机（`src/dpid/neigh/neigh.go`、`devscan.go`）**：彻底根治 `TestDevscanSim` 阶段 3/4 重负载下设备换 IP 后偶发跳回旧 IP 的悬案 —— 解析内核 `NDA_CACHEINFO.ndm_updated`（`UpdatedAgo`）化解 Linux 内核 `neigh_alloc` 对新建 `NUD_STALE` 表项预设的 `-60s` 初值惩罚；对已存在候选进入 `STALE / DELAY / PROBE` 冻结原有 `lastEvent` 防止消费端 `time.Now()` 调度延迟漂移反超；将 `STALE` 优先级提至单向探测态 `DELAY / PROBE` 之上；支持无 `NDA_LLADDR`（空 MAC）的 `RTM_DELNEIGH` 事件按 IP 精准清理失效候选并重选主 IP。
- **连接阻断与时长封锁（`conn_blocks.go`、`app_time.go`）**：修复 `expandConnBlocks` 遍历 Go `map` 满 200 个 IP 随机截断导致每 10 秒判定内容变更、反复拆建 `iptables` `HNC_CONNBLK` 链打满 CPU 的缺陷（改为按最近活跃时间戳 `Ts` 降序 + IP 字典序稳定排序后截断）；修复 `appBlockItems` 按字母序硬切前 64 个后缀导致内置抖音（92 个后缀）排在 `ieshuodong.net` 之后的 `snssdk.com`、`zijieapi.com`、`pstatp.com`、`ixiguavideo.com` 等 28 个核心域名 100% 漏封的漏洞（先做父域收敛去重，再将单应用上限扩容至 256、按类别扩容至 1024）。
- **DNS 接管、月度配额与随机 MAC 合并（`dns_takeover.go`、`limit_policy.go`、`mac_merge_action.go`）**：修复热点切换网段（`curSig != sig`）时跳过 `perr != nil` 自检失败拦截直接强挂 DNAT 导致全网断网 10 秒的缺陷（自检未通立即 Fail-Open 回退直连）；修复 `puLoadConfig` 默认返回 `BillingDay=1` 使 `rules.json` 结算日兜底沦为死代码及 `29..31` 日月度边界计算；在 `limit_policy` `reconcile` 改写 `rules.json` 前后双写状态防止进程收到 `SIGTERM` 重启后将临时时段限速永久污染为手动基线 `Base`；补齐随机 MAC 合并时漏累加的 `MonthRx` 与 `MonthTx` 双字段。
- **配对鉴权与并发写盘安全（`pair.go`、`action_v511.go`）**：移除 `readPairPending` 中未鉴权请求触发的无锁 `os.Remove(path)`，消除并发场景下误删主人刚生成的新配对码（TOCTOU）；将 `writeFileAtomic` 临时文件从共享进程 PID 命名升级为 `os.CreateTemp` 随机独占文件 + `Sync()` + `Rename()`，消除同进程多协程并发写盘交叉覆写竞态。
- **DPI 规则优先级、规则包防投毒与自学习上界（`output/rule.go`、`classify.go`、`rulepack.go`、`shared_infra.go`）**：修复 ASCII 排序中 `'_'` (`0x5F`) 排在 `'9'` (`0x39`) 之后导致外部导入规则 `_imported.json` 压制用户手写 `99-user-custom.json` 的优先级反转；为 `ruleCache` 补齐文件数与文件名 FNV-1a 结构摘要并改用单调递增 `seq` 驱动 `matcherCache` 重建（消除删空文件漏重载与 `&rules[0]` 切片底层数组复用 ABA 失明）；为 `rulepackSharedSuffixes` 扩充 `myqcloud.com`、`aliyuncs.com`、`bdydns.com`、`bytefcdn.com` 等 25 个国内多租户云底座保护后缀；限制 `inboundSources` 单目标最多记录 16 个源域名并加固防双域名 CNAME 洗白阈值。
- **TCP TLS 重组、异常流量告警与前台流分类模型（`tls_reasm.go`、`anomaly.go`、`flow_cls.go`、`fg_model.go`、`fg_hmm.go`）**：改用 RFC 1982 有符号序列号差值修复 TCP 32 位序列号跨 `2^32` 回绕丢包；将 `anomaly.go` 统计窗口修正为左开右闭 `(start, end]` 对齐 15 分钟桶后置时间戳，按有效历史文件天数计算均值并增设 `4 MB` 绝对基线保底下限（消除零流量日幸存者偏差与 10KB 心跳引发的 5000 倍假阳性告警）；将 `flow_cls.go` 第 7 维 `fcEdges[7]` 从自然对数 `ln` 校准回实际特征使用的 `log10(avgPktLen)` 分箱 `{2.08, 2.55, 2.95, 3.13}`；在 `fg_model` / `fg_hmm` 实装 ABR 视频虚拟播放缓冲池（`playBufSec`）、同应用多线程分块下载簇惩罚、新开应用秒切冲量与全网静默 `_none` 收敛加成。
- **C 裸 Netlink 守护进程与 tc eBPF 数据面（`clsact_ctl/main.c`、`hnc_tc_ingress.c`、`hotspotd.c`、`hnc_clsact.bpf.c`）**：修复 `NLMSG_NEXT(h, n)` 将尾包未对齐字节递减为负数后强转 `unsigned` / `size_t` 引发的 `4GB` 整数回绕栈越界读，补齐 Netlink 多分片循环、`EINTR` 重试与 `NLMSG_ERROR` 长度校验；重构 `clsact_ctl sync` 为「平滑更新活跃 IP + `BPF_MAP_GET_NEXT_KEY` 清扫失效旧 IP」两阶段对账，根治设备离线或取消限速后 DHCP 复用 IP 串限速的幽灵残留；在 `hnc_clsact.bpf.c` 增加 `bpf_skb_pull_data(skb, 34)` 拉平驱动分页线性区防止高速大包穿透限速，并改用掩码写入 `(skb->mark & ~0x00ffffffU) | (*mark & 0x00ffffffU)` 保护高 8 位 OEM 驱动路由标志；将 `hotspotd` 单实例判活升级为内核自动释放的 `flock(LOCK_EX | LOCK_NB)` 并在 `bind()` 前收紧 `umask(0077)`。
- **Shell 应用限速稳定性（`bin/apply_app_limits.sh`）**：全量补齐 `iptables -w 2` xtables 锁等待（仅在 `-C` 返回码严格等于 `1` 时补挂跳转链，防止撞锁时规则翻倍或整轮蒸发）；将开头的 `rm -f "$DIRTY"` 改为 `mv` 原子摘取 `.processing` 脏标记，避免同步期间新增的 DPI 映射变更丢失；新增配置与映射文件指纹摘要快路径，无变更轮次直接跳过每 30 秒无条件删建 `tc` HTB 类，消除周期性白送满额 `burst` 令牌与 TCP 锯齿抖动。

### Removed

- **移除旧过渡版「苹果风（`apple`）」独立主题选项**：界面风格精简收敛为「极简默认（`default`）」「赛博机能（`cyber`）」「液态玻璃（`liquid`）」三套鲜明视觉体系（旧本地偏好 `apple` 自动平滑迁移至 `cyber`）。
- **清理 `bin/hnc_json` 写后 6 重冗余 `awk` 校验**：保留写入 `.tmp` 阶段的单次落盘前语法门禁，移除 `rename` 后的二次全量 `awk` 重扫与 `batch` 循环内的逐轮重复校验（单次设备编辑从 6 遍全文件扫描降至 1 遍），并将滚动备份上限从 20 份收敛至 5 份。

### Internals

- **统一泛型文件缓存 `CachedFile[T]`（`daemon/hnc_httpd/filecache.go`）**：将散落在 `discover.go`、`app_Catalog` 等多处的手写 `mtime` 缓存统一收敛为带 `ino + size + mtime` 三元组校验与双重检查锁的泛型 `CachedFile[T]`，消除同秒原子替换漏检与锁外读盘旧快照倒灌（ABA）。

## [5.33.0-rc2] - 2026-10-16

**预览版 · 继续「只留一份」**(维护者 2026-10-15「继续全面清理」)。rc1 留着等定的两处(M2 看门狗检查、M3 offload / clsact 调度)也只留 Go 一份,再加 JSON 读写、DPI 规则、开机同步、进程判活等零散的「两份」。**仍是先于真机回归删旧代码**,真机有问题的退路是刷回 v5.32(或 rc1)。

### Removed

- **看门狗检查的 shell 版(M2)**:`watchdog.sh` 的 `probe_valid_hotspot` / `check_health` / `check_httpd_bind_drift` / `httpd_guard_*` 与 action `probe_hotspot` / `check_health` / `httpd_drift` / `get_iface`(未知 action 退 64);Go 侧删 30 分钟 shell 对照、「连错 3 次退回 shell」、开关 `run/wd_native.disabled`、5 秒健康缓存。httpd 漂移检查整项删除 —— 它依赖的 `run/httpd_bind_ip` 从 v5.26 起就没人写,Go / shell 两份都是空转。
- **offload / clsact 的 shell 守护(M3)**:`hnc_offload_guard.sh` 的 daemon 循环、pidfile、`run/offload_guard.owner`;`bin/hnc_clsact_watchdog.sh` 整个删(它的修复并进 `hnc_offload_guard.sh clsact_repair`);开关 `run/wd_m3.disabled`;service.sh 拉起两个 shell 循环的那段。clsact「要不要装」的闸门只留 shell `clsact_wanted` 一份(Go 不再自己判、不再自己探热点口)。
- **JSON 的 legacy 写法 / 读法**:`json_set.sh` 里约 400 行 awk 状态机 writer 与 grep reader(hnc_json 失败时的回退)、它自己的 `json.lock`、回退计数 `run/json_legacy_fallback.*` 与 `bin/json_legacy_fallback_status.sh`、`/api/sla` 的 `json_legacy_fallback_count`、设置页「JSON 退回 legacy」一行、已弃用的 `cfg_set` / `cfg_get`、没人调用的 `device_patch`;`json_set_batch.sh` 的逐字段串行回退;hnc_json 的内层锁 `hnc_json.lock`、`token-revoke` / `token-revoke-all` / `set-map-field`。`json_set.sh` 1124 → 约 300 行。
- **DPI 规则单文件 `data/dpi_rules.json`**(247 KB):与 `data/dpi_rules.d/` 的 478 条规则逐条内容相同的派生副本,连同 dpid 的单文件加载器、service.sh 的安装 / 按版本升级、`dpi_rules_import.sh --install-default`、生成它的 `tools/dpi_rules_split.py`。
- **clsact 旧开关键 `clsact_bpf_enabled`**(v5.9.7):开机一次性迁成 `clsact_bpf_mode` 后删除;`/api/config` 的同名字段、`clsact_bpf_enabled_set` 别名、切模式时同步写旧键、各处「缺 mode 时看旧键」的兼容一并删。
- **死代码 / 重复文件**:httpd 编进二进制的旧版远程界面(`web/app.html` 等)与 `/static/` 路由(磁盘页面读不到时回 503 说明安装不完整);`/api/stats` 的第二个统计源 `source=dpi`;hotspotd 的 BPF LSM `lsm/` 目录(链接的是永远返回「关闭」的 stub);两份多余的 `fork_probe` 二进制与没编进包的 `gofork_probe`;没有调用者的 `bin/device_class.sh` / `data/oui.txt` / `data/oui_db.json`;tc 限速 burst 的第二份公式;`tools/cleanup-src-hnc_httpd.sh`;运行目录里从没用过的 `api/`、不进安装包的 `test/` 的拷贝;不存在的 `bin/rules_repair.sh` 调用。

### Changed

- **httpd 远程端口自己按开关管**(新 `remote_listener.go`):`:8443`(+ `:8080` 跳转)按 `rules.json` 的 `remote_enabled` 开 / 关,10 秒看一次(文件没变不重读,读坏沿用上次结论),设置页切开关后立刻生效(原提示「约 1 分钟」从不成立 —— 要等 httpd 下次重启);监听失败只记日志下一轮重试,不再 `log.Fatalf` 连带本机 8444 一起退出。`-bind` 默认 `auto`(也可 `<私网 IP>` / `none`)。
- **httpd 启动参数只有一套**:service.sh 与看门狗都只传 `-hnc-dir`(之前 service.sh 按 `remote_enabled` 带 `-bind 0.0.0.0`、看门狗重拉时不带 —— httpd 崩一次或迁移一次热点网卡,远程访问就没了)。迁移热点网卡不再杀 httpd「重绑 IP」。
- **看门狗的热点探测**:`run/iface_detect.json` 超过 5 分钟或看不出结果时,跑一次唯一的探测器 `sh bin/hnc_iface.sh get`(动作名 `iface_detect`)再判;热点关着时每轮 1 个进程(原来 shell 版每轮 3 个)。**规则健康判不了**(netlink / iptables 跑不起来)→ 本轮跳过、计 `native_unknown`(`run/watchdog_actions.json`),自检「看门狗动作」累计 ≥ 10 次标黄并给处理办法;不再退回 shell。
- **JSON**:hnc_json 是 `run/json.lock` 的唯一持有者;新类型 `auto`(替代 json_set.sh / json_set_batch.sh 两份类型推断)、新命令 `del-device` / `replace`;`json_set.sh` 只做参数整理 + 调 hnc_json,hnc_json 失败 = 命令失败(不再静默改走旧写法);`json_doctor.sh restore` 走 `hnc_json replace`。
- **开机同步只一份** `bin/hnc_runtime_sync.sh`(post-fs-data.sh / service.sh 共用):hnc_httpd 内容变了才换(先停旧进程)。`prune_duplicate_hotspotd` 与 pid 校验并进 `bin/hnc_proc.sh`(service.sh / watchdog.sh 共用)。
- **httpd 的数据文件查找只一份**(`hnc_paths.go`):DPI 规则目录(原 3 份)、模块目录解析(原 5 份)。httpd 应用分级直接用 dpid 的 `output.AppTier`(原来是照抄副本);`/api/run_status` 的看门狗判活走 procfind。dpid 的热点网卡解析走 `ifacehint`。
- `activity.json` 新鲜度上限 shell 180 秒 → 120 秒,与 Go 读取器一致。

### Fixed

- **CI 打包检查**:第 4 步删 `bin/hnc_clsact_watchdog.sh` 时漏改 `artifact_sanity_check.sh` / `ci_preflight.sh` 的必需文件清单,CI 打包检查会以「required file missing」失败(分支尚未进 main,CI 没跑到);加了「清单里非 CI 产物都在源码树」的测试。
- 自检「进程拉起兼容」原来恒显示正常(看的是恒为 false 的 `go_fork_*`),改看 `c_fork_supported`。
- clsact 状态里「有人在管」原来 `pgrep hnc_clsact_watchdog`(v5.29 起恒为 false),改看 Go 看门狗。

### Internals

- 新测试(每条在 rc1 上失败或编译不过):`test_v533_single_checks.sh`(4)、`test_v533_json_single.sh`(6)、`test_v533_misc_single.sh`(6)、`remote_listener_test.go`(跟随开关 / 坏文件保持 / 端口被占重试 / Kick / TLS)、`TestScWatchdogActionsNativeUnknown`、看门狗 `native_test` / `budget_test` 改写(真实探测 ACTIVE 健康 1 小时 `iface_detect` ≤ 12 次、sh 合计 ≤ 25;规则健康一直判不了 → 不调 shell、不 restore)、`TestResolveCurrentIfaceUsesIfacehint`、`TestReadWatchdogStateProcfind`、`TestServeIndexNoEmbeddedFallback` / `TestStatsSingleSource`、offload / clsact 调度用例。测试框架 `test/lib.sh` 也拷 `bin/hnc_json`(之前只拷 `*.sh`,legacy 回退掩盖了它的缺席)。
- 自检(本容器):`HNC_SIM=1 sh test/run_all.sh` → 见下方版本收尾提交;`go vet` + `go test`(`src/dpid`、`daemon/hnc_httpd`)、`gofmt`、Go `android/arm64` 交叉编译、`pitfall_lint`、`version_consistency_check`、`ci_preflight`、`node --check` 全过;hotspotd NDK r27c arm64 / armv7 交叉编译。改了 Go(看门狗 / dpid / httpd)和 C(hotspotd 删 LSM),合并到 main 后 CI 要重编。

### 待维护者决定的「两份」(这一版没动)

这些是产品取舍或真机才能判断的,不是纯重复:

- 前台应用判断:经典模型 `fg_model.go` vs HMM `fg_hmm.go`。
- 未知流量分类:规则 vs 朴素贝叶斯(`flow_cls.go`)。
- 统计健康:shell 页面(`stats_health_summary.sh` / `json_health_panel.sh`)vs httpd 自检。
- 诊断工具三份:`bin/diag.sh`、`bin/diag/diag.sh`、`debug_bundle.sh` / `json_diag_bundle.sh`。
- 上行 ingress:netlink(`hnc_tc_ingress`)vs `tc` 命令兜底。
- 应用限速的共享 IP 旧行为开关 `app_limit_include_shared_ips`。
- 保留的镜像(两种语言各一份、有一致性测试):加密 DNS 解析器名单、垃圾主机名表(Go + 前端)、热点网卡名字模式(`hnc_iface.sh` + Go)、root 环境探测(`hnc_compat.sh` + Go)、IPv6 邻居(`neigh_v6.go` vs `neigh` 包)。

---

## [5.33.0-rc1] - 2026-10-14

**预览版 · 重复实现只留一份**(维护者 2026-10-14 决定:「所有重复实现都只留一份」)。同一件事原来有两三份实现、靠开关切换或互相兜底,这一版每件事只留一份:设备发现只留 Go 版、dpid 守护只留 C launcher + Go 看门狗、`device_detect.sh` 的 shell 扫描兜底删掉。**这是先于真机回归删旧代码**(原计划正式版之后按真机结论再删);旧引擎的退路随之消失,真机上设备发现 / dpid 守护有问题时的退路是**刷回 v5.32**(那一版 `data/m4_owner` 写 `c` 可回 C 版发现)。

### Removed

- **hotspotd 的 C 版设备发现**(邻居表事件 + ARP 全量扫 + DHCP / mDNS 名字解析 + mDNS worker + 写 `devices.json` / `hostname_cache.json`),连同 `hostname_cache.c` / `oui_override.c` / `mdns_worker.c` 与只给它用的辅助函数。hotspotd 只剩硬件加速兜底(offload 调度 / BPF;netlink 只订阅链路事件)和控制接口;`hotspotd.c` 2476 → 约 570 行。
- **设备发现的单写者开关与配套**:`data/m4_owner` / `run/m4_owner.current`、C↔Go 切换与每轮纠偏、影子比对(`m4_shadow.go`、`run/m4_shadow.json`、`run/wd_m4_shadow.disabled`)、演练写者(`run/wd_m4_drill` → `run/devices.go.json`)。看门狗拉 hotspotd 不再带 `--no-discovery`(hotspotd 照收这个旧参数)。
- **dpid 守护的两条备选**:shell `bin/hnc_dpid_guard.sh`、Go `hnc_dpid_supervisor`(源码、CI 构建步骤、chcon / 清理 / 产物检查条目)与开关 `run/wd_m5.disabled`;service.sh 的三选一与哨兵里「M5 关」时的 dpid 救命段;dpid 只给 shell guard 用的 `-write-blind-state` / `-blind-iface` 参数。
- **`device_detect.sh` 的 shell 兜底**:shell 轮询 daemon、shell ARP 扫描、shell 名字解析(`run/hostname_cache`、`dumpsys` / `mdns_resolve`)、「`hnc_iface.sh` 缺失时」的旧热点网卡探测链。736 → 225 行。
- **两张表的 C 副本**:厂商(OUI)表只剩 Go 的 `src/dpid/devname/oui_table.txt`(删 `tools/extract_oui.py`);垃圾主机名表只剩 Go + 前端两份。

### Changed

- **WebUI「刷新」(`device_detect.sh scan`)改走「请求 + 回执」**:往 `run/devices.refresh` 写一个 nonce,看门狗的写者全量扫 + 强制写 `devices.json` 后把同一个 nonce 写进 `run/devices.refresh.ack`;`scan` 等到回执(最多约 2 秒,实测 0.3–0.5 秒)再数设备。原来是 SIGUSR1 给 hotspotd、1 秒后比 `devices.json` 的**秒级** mtime —— 同一秒里刚写过一次就误判「没刷新」,退回 shell ARP 扫描(又一份发现实现)。写者不在(热点没开 / 看门狗没跑)时按现有文件数,不再扫。
- **`device_detect.sh daemon`** 只拉起 hotspotd,没有二进制 / 起不来时直接返回(原来进 shell 轮询死循环);`status` 在 hotspotd 不在时输出 `hotspotd not running`。
- **hotspotd `STATUS`** 不再追加 ` discovery:0`,`devices:N` 一律数 `devices.json`。
- **`run/dpid_launcher.choice`** 只认 `launcher` / `direct`;旧版留下的 `guard` / `supervisor` 按缺失处理(launcher 二进制在就按 launcher)。`capability_probe.sh` 的 `selected_launcher` 只报 `c_launcher` / `direct`。
- **自检「看门狗动作」**:设备发现一段改成「设备发现(Go 看门狗): 写 N 次 / 失败 N 次」(`watchdog_actions.json` 去掉 `m4_owner` / `m4_switches` / `m4_checks` / `m4_mismatch`)。

### Fixed

- **`/api/proc_health` 的 dpid 守护计数恒为 0**:`dpid_guard_main` / `dpid_guard_total` 数的是 shell guard 的进程,v5.30 起默认走 C launcher,launcher 在跑也报 0。改数 `hnc_launcher`(看门狗拉起的 launcher 父进程不是 1,不按 PPID==1 数),两个 launcher 同时在 → `warn`;前端标签「guard」改「launcher」。`procfind` 的 `dpid_guard` 定义同样改认 launcher。

### Internals

- 开机 post-fs-data 清掉旧版本留下的开关 / 影子 / 演练 / shell 缓存文件(只删不读)。`diag.sh` 的「hostname 缓存」改看 Go 的 `data/hostname_cache.json`。
- 模拟设备:v5.30 / v5.31 / v5.32 三套 C / Go 对照场景合并成一套 Go 验收 `test/sim/run_devscan_sim.sh` + `TestDevscanSim`(`HNC_SIM=1 sh test/run_all.sh` 里跑):6 台逐字段(DHCP 真名 / 垃圾名 / 手动名 / 黑名单)、解除黑名单 + 刷新回执、换 IP 后 75 秒不跳回、网关找旧 IP 到 FAILED 不跳回、表项全 STALE 后重扫仍是新 IP、离开后约 8 秒下线、悄悄离开仍在、换 IP 重连、一次连 5 台。本容器实测:换 IP 5.2–5.7 秒报出新 IP,离开 8.4 秒下线,刷新回执 0.3–0.5 秒。
- 新测试(每条在 v5.32 上失败或编译不过):`daemon/hotspotd/test/test_hotspotd_ipc.c`(真实 `handle_client` / `nl_process`:REFRESH touch 文件、STATUS 数文件、GET_DEVICES 转发、只管链路事件)、`test_v533_scan_refresh.sh`(4 条)、`TestRefreshTriggersFullSync`(回执出现时 `devices.json` 已是这次扫描的结果)/ `TestReadNonce` / `TestWriterTick` / `TestHotspotdDaemonArgs`、`TestScWatchdogActionsShowsDevWriter`、`TestBuildProcHealthLauncherCounted`、`test_v530_m5.sh` 改写(抽 service.sh 真实开机选择段跑 launcher 能用 / 不在 / abort,旧二进制与开关摆着也不选;4 条在 v5.32 上失败)、`test_dpid_choice.sh`(3 条)。
- C 改动:本机 gcc 完整编译链接(不含需要 libbpf 的 BPF 适配器)、NDK r27c arm64 / armv7(API 28)交叉编译通过,零警告(原来的两个旧警告随删掉的代码一起没了)。改了 Go(看门狗 / dpid / httpd)和 C(hotspotd),合并到 main 后 CI 要重编这几个二进制。
- 文档:README(中英:组件职责、升级与回退)、ARCHITECTURE(hotspotd / dpid 守护历史、devices.json 写者、pidfile)、CODEMAP(权威实现表、第 9 节)、API.md(§29)、ROADMAP(v5.33 行、M4 / M5)、`daemon/hotspotd/README.md`、`src/launcher/README.md`。
- 自检(本容器):`HNC_SIM=1 sh test/run_all.sh` → `ALL PASS: 542/543 (1 skipped)`(跳过的是源码树里没有 httpd 二进制的打包用例,与 v5.32 相同)。条数比 v5.32 的 550 少:删掉了 C 版发现 / shell guard / 影子 / 演练 / 开关切换的测试,三套模拟场景合成一套。`go vet` + `go test`(`src/dpid`、`daemon/hnc_httpd`)、`gofmt`、Go `android/arm64` 交叉编译、`pitfall_lint`、`version_consistency_check`、`ci_preflight`、`node --check`(`webroot/js/*` + `index.html` 内联)全过。

### 还剩的「两份」(这一版没动,等维护者定)

- 看门狗原生检查 vs shell 动作(M2,`run/wd_native.disabled`;每 30 分钟拿 shell 版对一次答案,连错 3 次退回 shell)。
- offload / clsact 守护的 Go 调度 vs shell 守护(M3,`run/wd_m3.disabled`)。
- 这两处的「旧版」是兜底 / 对照,删了就没有自动退回;要不要也只留一份由维护者定。

---

## [5.32.0-rc1] - 2026-10-10

**预览版 · 收尾与正式版候选**(工作文档 `docs/WORK-v5.32.md`)。不加新功能,把已知的账还清、把「退回 C 版」这条退路练通;**不改设备发现的默认值(仍 `go`)、不删旧代码**,正式版(去掉 `-rc`)等维护者真机回归后由 Claude 发。

### Fixed

- **未知应用建议名:启动指纹来源从未生效过**。`buildSuggest` 对组内 `domains` 误用了只认字符串数组的 `strList`,而真实形态是对象数组(`[{"name": "…"}]`),特征 token 集合永远为空 —— 「本机应用里写死了这些域名」的启动指纹提名一次都没出来过。抽出 `domainNames()`(取每个对象的 `name`,兼容字符串数组;证书探测目标的 `firstHost` 同步复用),`buildSuggest` 换用之。
- **设备合并丢「按应用分优先级」**。`ruleState` 没有 `app_qos` 字段,旧设备开着它、合并到新 MAC 后静默丢失(限速 / 延迟 / 低延迟 / 白名单 / 黑名单都迁,唯独它不迁)。补齐:读 `rules.json` 的 `app_qos`、迁移块下发 `app_qos_set`(带回滚)、阶段二旧设备清理。布尔开关无冲突可言,下发只写 `rules.json` + 脏标记(看门狗 3 秒内重排计划),不需要设备在线。
- **扫描计数恒为 1**。`device_detect.sh` 的 SIGUSR1 扫描按「含 `"mac"` 的行数」数设备 —— `devices.json` 是单行紧凑 JSON(C / Go 两个写者都这么写),恒为 1。改为数 `"mac":"` 的出现次数(与 hotspotd `STATUS` 数设备的口径一致,转义 hostname 里的 `"mac"` 不误数),并新增 `count` 子命令独立暴露。
- **C 版重扫报回旧 IP(v5.31 记下的老问题)**。`SIGUSR1` / 初始化触发的 `scan_arp` 读 `/proc/net/arp`,同一 MAC 换 IP 后旧表项还在(STALE),旧行为按行序「后处理者无条件覆盖」—— 重扫可能把设备改回旧 IP。现在首选 netlink `RTM_GETNEIGH` dump(独立 socket,不干扰事件流),候选带 `NDA_CACHEINFO` 的最近确认时间,已知设备的 IP 只被**更近确认**的候选改写(单调,与行序无关);读不了 netlink(老内核 / 权限)退回 `/proc/net/arp`,行为与旧版完全一致。netlink 事件路径不动(事件本身是实时的,直接覆盖没错)。
- **一处 gofmt**:`dpid_replay/replay_test.go` 文件尾多余空行;顺带把基线遗留的 5 个未格式化 httpd 文件(注释对齐差异)一并 `gofmt`。

### Changed

- **Go 写者空闲降频**:热点开着时主循环原来固定每 200ms 醒一次,现在「有待写变化 / 有待解析的名字 / 在途解析」时 200ms、全空闲 500ms(审查时由 1 秒改为 500ms,见下)。`REFRESH` / `SIGUSR1`(touch `run/devices.refresh`)的 mtime 检查每拍都做,`device_detect.sh scan` 依赖的「1 秒内 `devices.json` mtime 变了」照旧成立。

### Internals

- **退路演练(T3,不改默认值)**:默认值在测试里可替换、生产仍只写一处 —— 新增包级 `m4OwnerDefaultOverride`(生产永远为空)+ `m4OwnerDefaultNow()`;`readM4Owner` 的缺文件 / 不认识内容两个分支都走它。单测 + 模拟设备场景(`TestM4SimDefaultC`:模拟 v5.31 升级上来的手机 —— 无 `data/m4_owner`、`run/m4_owner.current` 还是上次的 `go`、hotspotd 以 `--no-discovery` 跑 → 默认换成 `c` 后一轮内恢复发现、写出全部设备;再换回 `go` → 切到 Go 版;写日志确认写者不交错)验证「正式版把默认值改成 `c`」这一步改了就能用。
- 新测试:`test/unit/test_v532_scan_count.sh`(计数 3 项)、`daemon/hotspotd/test/test_scan_arp_ip_select.c`(host 编译,21 项断言:dump 解析 + 单调合并,接入 `test/unit/test_v532_scan_arp_c.sh`)、`test/sim/run_m4_sim_v532.sh` + `test/unit/test_v532_sim_rescan.sh`(T2 场景:换 IP 后不发包直接 `SIGUSR1` 重扫 ×3 + 重启 ×2,每次都是新 IP)、`TestM4NextTickMS` / `TestRunnerIdleWakeRate`(T4)。每个修复都有「改动前会失败」的证据(BASE 干净树上新测试编译失败或行为断言不过,验证输出见提交说明)。
- hotspotd C 改动(`scan_arp` / `nl_parse_dump_msgs` / `scan_apply_candidate` / `Device.confirmed_at`)本机 gcc 完整编译链接通过(含全部生产文件);**未在 NDK 下交叉编译**(本沙箱无 NDK;CI 按 `.github/workflows/build.yml` 编,审查时 Claude 用 NDK 编)。
- 模拟设备(T2 / T3 场景)**本沙箱无 root 未跑**;维护者云端容器 `HNC_SIM=1 sh test/run_all.sh` 跑,报告 `m4_sim_v531_report.txt` + `m4_sim_v532_report.txt`。
- 文档:README(hotspotd / hnc_watchdog 职责与现状一致、新增「升级与回退」段:5.29 自动回滚、`data/m4_owner` 的退路用法)、ROADMAP(v5.32 标 rc1 [OK])、CODEMAP(m4_owner 段补 v5.32 变化)、API.md(devices.json 写者说明修正)。

### 审查修复(Claude,合入前)

GLM 交来的 7 个补丁在 Claude 的云端容器里套上(`git am` 到 `78a4c08` 之后),跑全套自检、三套模拟设备场景和 NDK 交叉编译,发现以下问题,逐条修复;代码问题每条都配了「改动前会失败」的测试(审查前的代码下失败、修复后通过;C 的两条用「只回退那一行」验证)。

- **T4 空闲降频会被邻居事件「饿死」**:主循环每圈(包括收到邻居事件的那一圈)都把定时器重置成 200ms —— 事件间隔只要持续短于 200ms(设备多、或有设备狂发 ARP),定时器就一直被往后推、永远不响;去抖写盘、`REFRESH`、名字派发、30 秒全量兜底全在定时器分支里,全部停摆(测试里 1.5 秒醒拍 0 次,`devices.json` 一次没写)。改为固定节拍(Ticker),周期只在节拍分支里按状态调;事件分支只许把周期调快、不许推迟下一拍。
- **T4 空闲 1 秒会让「刷新」超时**:`device_detect.sh scan` 发 SIGUSR1 后只 `sleep 1` 就比 `devices.json` 的修改时间;空闲 1 秒一拍时最坏要 1 秒才看到 refresh(测得 1.0015 秒),再加 hotspotd 转发和写盘就超出窗口,退回 shell 扫描。空闲周期改为 500ms(仍比原来的 200ms 少醒六成),最坏约 0.5 秒。
- **T2 槽位复用把上一台设备的 IP 报给新设备**:`alloc_device` 复用离线设备的槽位时不清零,新加的 `confirmed_at` 沿用上一台设备的确认时间;新设备的候选「不够新」,IP 不更新,于是带着上一台设备的 IP 写进 `devices.json`(两台设备同一个 IP)。设备 90 秒没动静就会被标离线、槽位被复用,之后用户点「刷新」即可触发。复用时把确认时间清零。
- **T2 确认时间截到秒 + 用墙上时钟**:1 秒内先后确认的两条表项打平,又回到看行序(正是 T2 要消灭的);墙上时钟回拨时旧记录显得「更新」,重扫再也改不动 IP。改为 CLOCK_MONOTONIC 毫秒(内核给的是 10ms 精度)。
- **T2 netlink dump 收包**:没认 `NLMSG_DONE`,只靠「收到候选后 10ms 没新数据」判断结束 —— 热点上没设备(候选 0 条)时每次空等满 500ms;收包出错被当成「0 台设备」而不是退回 `/proc/net/arp`;信号打断(EINTR)直接放弃 netlink。都改了。
- **T1 合并:「按应用分优先级」与「延迟模拟」互斥没处理**:两者都占设备的下行队列,`app_qos_set` / `delay_set` 在另一项开着时都拒绝。旧设备开着一项、新 MAC 开着另一项时,GLM 的实现照样去开 —— 被动作拒绝,整个合并回滚成「merge failed」,带 force 也合并不了(合并 `app_qos` 之前这种情况会成功、只是丢设置)。现在先报冲突;force 时以旧设备为准,先关掉新 MAC 上互斥的那一项(带回滚)。GLM 的测试夹具里旧设备同时开着延迟和 `app_qos`(真机到不了的状态),假动作也不模拟互斥,所以没测出来;假动作现在照真动作拒绝。
- **T1 计数补测接线**:GLM 只测了新的 `count` 子命令;WebUI「刷新」走的是 `device_detect.sh scan` → `do_scan_via_daemon`,补一条用假 hotspotd(收到 SIGUSR1 写 3 台)驱动真实 scan 分支的测试(旧代码返回 1)。
- **测试会杀掉真实进程**:`test_rollback.sh` 的「崩溃循环」用例往假 pidfile 写 1000–1005、2001,回滚代码真的对它们 `kill -9` —— 审查时把容器里 PID 1005 的 `run_all` 本身杀了。假 pid 改到 Linux pid 上限之外。
- **v5.32 模拟场景第 1 轮「没得选」**:设备刚连上 1 秒就换 IP,网关对旧 IP 的回包探测落空、旧表项直接 FAILED,重扫时邻居表里只有新 IP 一条(GLM 自己的报告里 `.101 FAILED`)。现在开头等网关确认旧 IP 可达再换;每轮重扫前断言该设备至少两条有效表项,否则判失败(测试纪律第 12 条)。加固后用旧 hotspotd 跑:第 3.2 轮重启后报回旧 IP `.113`(期望 `.122`)。
- **v5.30 模拟场景时序竞争**:hotspotd 收不到 FAILED 事件的 MAC,只能靠「90 秒没有邻居事件」判离线;第 3 步等 tv 离开时其余 5 台也不发包,赶上 30 秒一次检查的相位就一起过期(约两成概率,审查时复现)。等的时候让留下的设备每 20 秒发一个包。
- **文档**:「5.x 正式版说明草稿」只写了设备发现一项(其余一句「详见各版 CHANGELOG」),且说 C 版靠轮询 ARP(实际一直订阅内核邻居事件),按 5.19–5.32 各版重写;README 说回退备份在模块目录(实际是 `/data/local/hnc/.prev`,升级时自动打的快照)、改 `m4_owner` 要重启(不用,约一分钟内生效),已改。
- **换 IP 后跳回旧 IP(C 事件路径 + Go 写者,维护者让按模拟结果定方案后修)**:新加模拟场景(`TestM4SimNoFlipBack`,C 与 Go 看同一份内核邻居表、每 0.5 秒同时记两边报的 IP)实测:
  - 换 IP 后不再用网:C 版第 25–30 秒报回旧 IP(旧表项老化成 STALE 的通知「来一条覆盖一条」),直到新 IP 自己老化才纠正;Go 版没事。
  - 网关还有流量去找旧 IP(换 IP 前的连接没断干净):旧表项 DELAY → PROBE → FAILED。**C 和 Go(默认写者)都被 PROBE 的通知抢回旧 IP,而且一直停在那儿** —— 旧表项 FAILED 的通知不带 MAC,两边都认不出是谁、直接丢掉;新 IP 闲着不会再有通知。Go 版按「状态优先」挑 IP,PROBE 排在 STALE 前面。
  - 方案(两边同一条规则,重扫也一样):**设备的 IP = 内核最近一次确认可达的那条表项**,确认时间打平时才看状态。STALE / PROBE / DELAY 只是老化或网关在怀疑,不是设备在用这个 IP 的证据。C 版事件路径改用与重扫共用的 `ip_should_switch`(通知里的 `NDA_CACHEINFO`),Go 版 `pickIP` 把确认时间提到状态前面。
  - 代价:内核新建表项时把确认时间回拨 60 秒(模拟实测),新 IP 要等网关确认它可达(约 5 秒)才被采用 —— 与 Go 版原来的表现一致。修复后同一场景:两边约 5 秒报出新 IP(两次实测 C 5.2 秒、Go 5.2–5.7 秒),之后两步都不再跳回;旧代码下 C 单测(真实 `nl_process`,socketpair 喂通知)与 Go 单测都失败。场景接进 `run_m4_sim_v532.sh` 第 6 步。
- **设备走了要等 90 秒才下线(C / Go 都是;维护者让直接修)**:模拟设备上 `ip monitor neigh` 实测,设备离开后网关去找它:表项 STALE →(发包)DELAY → 5 秒后 PROBE(通知带 MAC)→ 约 8 秒 FAILED,**FAILED 的通知不带 MAC**(内核在表项失效时不给链路地址)。两边原来都按 MAC 找、找不到就丢 —— 代码里「FAILED 才真正下线」从没生效过,只能等 90 秒没事件。现在按 IP 认:
  - hotspotd:`mark_ip_failed` 把「当前 IP 就是它」的设备标成待核实,主循环立刻做一次**只看这几台**的核实扫描(`scan_arp_ex(1)`,不刷新别的设备,免得推迟它们的 90 秒离线);还有别的有效表项(刚换了 IP)就留下并换到最近确认的那条,没有就下线。旧 IP 失效不影响当前 IP。
  - Go `devscan`:`failIPLocked` 按 IP 找到认这个 IP 的设备,去掉这条候选,一条不剩就下线、否则重挑;30 秒兜底的 dump 里看到 FAILED 表项也补一次。表项被回收(DELNEIGH,非 FAILED)只去掉候选、不下线不改 IP —— 免得之后重挑到内核里已经没有的表项。
  - 只认 FAILED(INCOMPLETE 是「正在解析」,不算)。模拟场景第 3 步:修复后 C 8.2 秒、Go 8.5 秒下线(FAILED 本身约 8 秒出现);用上一提交的代码跑同一场景,两边 25 秒后都还列着它。C 单测第 5 组(真实 `nl_process` 收不带 MAC 的 FAILED)、Go 单测 4 条(旧代码下全失败)。
  - 「悄悄离开」(没有流量去找它,表项一直 STALE)照旧靠 90 秒无事件下线 —— 内核这时什么也不发。

自检(本容器,`HNC_SIM=1 sh test/run_all.sh`):基线 `78a4c08` 542/544(1 失败 = v5.31 场景里 hotspotd 报回旧 IP,正是 T2 要修的;1 跳过);GLM 原样 547/549(1 失败 = 上面的 v5.30 场景时序竞争;1 跳过);审查修复后 549/550 全过(1 跳过 = 源码树里没有 httpd 二进制的打包用例);第二轮(换 IP 不跳回)、第三轮(FAILED 按 IP 认、离开约 8 秒下线)后各再跑一遍,仍 549/550 全过;v5.30 场景里 hotspotd 发现设备离开从 106–120 秒变成 5 秒(与 Go 一致),v5.32 场景第 6 步三段全过。旧 hotspotd 跑加固后的 v5.32 场景:第 3.2 轮重启后报回旧 IP `.113`(期望 `.122`),新代码五轮全过。

C 改动用 NDK r27c 交叉编译(arm64 / armv7,API 28,不含需要 libbpf 的 BPF 适配器)通过,无新增警告;本机 gcc 完整编译通过。

---

## 5.x 正式版(草稿,等维护者真机回归后发)

> 审查时重写(GLM 交的草稿只写了设备发现一项)。相对上一个正式版 **5.18.0** 用户能感知到的变化,按功能归类;正式发版时由 Claude 挪进正式版小节,并按真机回归结论改「设备发现默认值」一条。

**界面**
- 液态玻璃风格(v5.19,v5.30 rc2 补了玻璃浓度滑块、暗边高光、滚动时顶栏变实底);切页空白、点按钮乱跳 / 闪回 / 动画叠加修掉(v5.19 / v5.23);设置页与设备卡折叠精简(v5.23)。
- 自检报告(v5.20)、兼容性报告一键脱敏导出(v5.29)、识别自评面板(v5.24)。

**管控功能**
- 设备流量配额、分时段限速、本机 / 热点月流量(分卡)(v5.19)。
- 应用使用时长、时长上限、按类别封锁、未识别流量(v5.19);按应用限速避开共享 CDN(v5.20)。
- MAC 随机化合并(同一台设备换随机 MAC 后把设置搬过去,v5.21;v5.32 补上「按应用分优先级」一起搬)。
- 按应用分优先级(下行三档:实时 > 交互 > 后台;**默认关、逐台开**,与延迟模拟互斥)(v5.30)。

**应用识别(DPI)**
- TLS 指纹学习、IP 归属、流量形态、前台应用推断,可手动纠正;可选 DNS 接管(v5.23)。加密 DNS 策略、VPN / 代理识别与共现推断(v5.21)。
- 新识别器:QUIC 传输参数指纹、启动指纹、HMM 前台(都先影子运行)、规则库扩充(v5.27);「新发现的应用」自动起名建议、聚类准确率(v5.28);排除公共 DNS / CDN(v5.30)。
- 导出 / 导入「我的规则包」(v5.27)。

**稳定与省电**
- 按活动状态自动降频、功耗自测(v5.22);看门狗与 dpid 守护收口(v5.25–v5.26、v5.30:守护链 4 层 → 2 层,v5.33 删掉备选);看门狗检查改 Go 直接读内核、两个常驻 shell 循环并进 Go(v5.29)。
- 升级自检 + 自动回滚(v5.29 起:新版本核心进程起不来 / 崩溃循环 → 自动退回上一版并钉住)。
- 32 位 ARM(armv7)安装包(v5.22)。

**设备列表**
- 在线时长按分钟累计、`null` 之类的垃圾主机名当没名字(v5.30)。
- 设备发现与名字解析换成 Go 实现(v5.31 起;v5.33 起只剩这一份,hotspotd 只留硬件加速兜底):行为与原 C 版对齐(同一套名字优先级与垃圾名过滤、厂商表单一数据源)。v5.32 起挑 IP 用同一条规则(内核最近一次确认可达的表项):设备换 IP 后不再跳回旧 IP(新 IP 约 5 秒后、系统确认可达时才显示),C 版重扫也不再报回旧 IP;设备离开后,有流量去找它时约 8 秒下线(原来 90 秒)。
- 设备扫描计数修正(WebUI「刷新」返回的设备数之前恒为 1,v5.32);「刷新」改为请求 + 回执,不再偶尔误判超时(v5.33)。

**怎么退回**
- 设备发现:v5.33 起只有 Go 版,开关 `data/m4_owner` 已删;真机有问题的退路是刷回 v5.32(那一版写 `c` 回 C 版)。
- 整个版本:升级后若核心进程起不来,v5.29 起会自动回滚;也可以手动刷回上一个版本的 ZIP。

**正式版时再定**:v5.33 已按维护者决定删掉 shell guard、Go supervisor、hotspotd 的发现代码和 `device_detect.sh` 的 shell 兜底(原计划正式版后按真机结论删);剩下方案 B(hotspotd 退役)和 M2 / M3 的 shell 兜底要不要也只留一份。

---

## [5.31.0-rc1] - 2026-10-09

**预览版 · 迁移 M4 方案 A:设备发现与名字解析搬进 Go 看门狗**(工作文档 `docs/WORK-v5.31.md`)。

### Changed

- **设备发现(谁在线、IP 是多少)由 Go 看门狗接管**:热点活跃时,看门狗订阅内核邻居表(netlink)实时感知设备上线 / 换 IP / 离开,每 30 秒再做一次全量兜底(事件丢了也能追上),写出与 hotspotd 完全同格式、同字段的 `data/devices.json`。在线语义不变:条目可用就刷新活跃时间,90 秒没动静才判离线(常量与 hotspotd 同名同值);同一设备换 IP 期间新旧表项并存时,按邻居状态挑 IP(REACHABLE > DELAY > PROBE > STALE,同状态取最近一次事件)—— 这是工作文档明确要求的唯一一处行为差异,其余逐字段对齐。
- **设备名解析(manual → DHCP → mDNS → 缓存 → 厂商 → MAC 六级)同样搬进 Go**:优先级、`hostname_src` 取值、垃圾名(`null` / `localhost` / 纯数字…,复用 v5.30 T1b 的同一张表)过滤与 C 版一致;DHCP 走 `dumpsys network_stack`(直 exec、500ms 超时),mDNS 复用 `bin/mdns_resolve`(-t 800,异步、每秒最多一台);缓存仍读写同一份 `data/hostname_cache.json`(格式不变,只有当前写者写)。厂商表抽出唯一数据源 `src/dpid/devname/oui_table.txt`(`tools/extract_oui.py` 从 C 表生成,Go 用 `go:embed` 读;`test/unit/test_v531_oui_table_sync.sh` 核对两边逐条一致),随机 MAC(LAA 位)跳过厂商表、`data/oui_overrides.json` 用户覆盖优先,都与 C 对齐。
- **hotspotd 瘦身成硬件加速兜底 + 控制接口**:新参数 `--no-discovery` —— 不扫 ARP、不处理邻居事件、不写 `devices.json`、不写 `hostname_cache.json`、不起 mDNS worker;offload 调度 / BPF limit_map / `OFFLOAD_*` / `GET_DEVICES` 照常(netlink 仍订阅,链路事件继续喂 offload 调度器)。`REFRESH` / `SIGUSR1` 在该模式下改为 touch `run/devices.refresh`,Go 写者每 200ms 看 mtime、变了立刻全量扫一次并写 —— `device_detect.sh scan`「1 秒内 `devices.json` mtime 变了」的判断因此照旧成立。`STATUS` 追加 ` discovery:0`(只增不改),`devices:N` 改为数 `devices.json` 里的设备(读文件数 `"mac":"` 字面量,不解析 Go 的 JSON)。C 版发现代码保留不删。
- **单写者规则与开关 `data/m4_owner`**:任何时刻 `devices.json` 只有一个写者。开关内容 `go` / `c` 双向可强制,文件不存在 = 用默认(rc 默认 `go`,就 是要在 rc 上验它);内容不认识 = 用默认并记一行日志;看门狗每轮(约 60 秒)读,不用重启手机。切换严格「先停后起」:c→go 先让 hotspotd 带 `--no-discovery` 重启并确认(`STATUS` 回 `discovery:0`,5 次 × 300ms;确认失败回滚并 5 分钟内不重试),再启 Go 写者;go→c 先停 Go 写者(等当前这次写完)再原参数重启 hotspotd;中间几秒没人写,文件保留上一版。`bin/device_detect.sh` 的 shell 兜底在 Go 模式下不写 `devices.json`,拉起 hotspotd 时按 `run/m4_owner.current` 带不带 `--no-discovery`(开机窗口的第一道防线,看门狗首拍再纠偏);v5.30 的影子比对在 Go 模式下停(hotspotd 已不发现,没得比),C 模式照旧。演练模式(`run/wd_m4_drill` 存在):Go 写者只写 `run/devices.go.json`,给模拟设备的「全字段影子比对」用,不碰正式文件。
- **自检可见**:自检「进程与资源 → 看门狗动作」一行新增「设备发现:Go 版 / C 版(开关 data/m4_owner; Go 写 N 次 / 失败 N 次, 切换 N 次)」;`run/watchdog_actions.json` 相应增加 `m4_owner` / `m4_go_writes` / `m4_go_write_fails` / `m4_switches` 字段,只读快照、不参与动作合计。Go 写者每次落盘在 `run/m4_go_write.log` 记一行时间戳(与 hotspotd.log 的 `JSON written` 行对照,用于「没有两个写者交替写」的验收)。

### Internals

- 新包 `src/dpid/devscan`(设备表纯逻辑:事件 → 表、全量兜底、90 秒离线、多 IP 挑选、`devices.json` 渲染;9 项单测含与 hotspotd 同输入样例的逐字段一致)与 `src/dpid/devname`(六级名字解析 + OUI 数据文件;单测覆盖每级命中 / 跳过、垃圾名、`cache:` 回放、与 C 表锚点一致;缓存回放的来源前缀与 C 代码一致是 `cache-`)。看门狗侧 `m4_owner.go`:owner 状态机、Go 写者运行器(rc30.9 的毫秒级去抖算法逐参数对齐:200ms 硬限速 / 500ms 空闲即写 / 200ms 合并窗口 / 30s 兜底;流量字节 5s TTL、`stats_all` 3s 超时参数分开传不经 shell)。
- hotspotd C 侧改动:`--no-discovery` 全部门控 + `REFRESH` / `SIGUSR1` 转发 + `STATUS` 追加;新增 `daemon/hotspotd/test/test_no_discovery.c`(host 编译,数设备 / 默认模式,接入 `test/unit/test_v531_no_discovery_c.sh`)。**C 改动未在 NDK 下交叉编译**(本沙箱无 NDK;CI 按 `.github/workflows/build.yml` 编),本机 gcc 完整编译通过。
- 模拟设备:`test/sim/run_m4_sim_v531.sh`(场景照 WORK §4 T5 写好)+ `TestM4SimV531`(fields / go 两模式,逐字段比 `last_seen` / 字节以外全部;`simnet.sh` 支持 `HNC_SIM_HOTSPOTD_ARGS` 透传)。**本沙箱无 root,未跑**;维护者云端容器 `HNC_SIM=1 sh test/run_all.sh` 跑,报告 `m4_sim_report.txt` + `m4_sim_v531_report.txt`。
- T0 基线(本沙箱):dpid `go vet ./...` + `go test ./...` + 4 个 android/arm64 交叉编译 + linux/arm vet 全过;`sh test/run_all.sh` 533/548 通过,13 项失败全部是 `bin/hnc_json`(shebang `/system/bin/sh`)在本 Linux 无该解释器所致的环境差异(维护者环境 538/540 全过),非代码回归;`HNC_SIM=1` 需 root 未跑。


### 审查修复(Claude,合入前)

GLM 交来的 5 个提交在 Claude 的云端容器里套上、跑全套自检和模拟设备后发现以下问题,逐条修复;每条都配了「改动前会失败」的测试(审查前的行为下失败、修复后通过,验证方式见提交说明)。

- **Go 模式下设备名一直卡在 `pending` / MAC 尾号**:异步名字解析做完只改了内存表、没通知写盘,名字要等下一次邻居事件才写出去(GLM 自己写的模拟场景里一直没写出)—— 这一条就会触发 v5.31 工作文档 §8「设备名比 C 版差」的退路。解析回填后立刻标记待写。
- **手动命名被转成小写**:读 `device_names.json` 时把整个文件转小写再取名字,「客厅的Mac」变「客厅的mac」、「iPad」变「ipad」。改为只在找 MAC 时不分大小写(与 C 一致),名字原样取。
- **开机 / 退回 C 版后可能没人发现设备**:`run/m4_owner.current` 开机不清,`device_detect.sh` 按上次会话的值拉起 hotspotd;上次是 go、这次开关是 c(正是 v5.32 退路要用的「改回 C 版」)时,看门狗首拍直接认定 C 版、不动 hotspotd、也不起 Go 写者 —— hotspotd 在 `--no-discovery` 下跑,设备表冻结。现在每轮用 `STATUS` 核对 hotspotd 实际在不在做发现,与开关不符就纠正(两个方向都管)。
- **切换时 hotspotd 可能停摆**:切换先让 hotspotd 退出再重拉,但重拉受「60 秒内不重复拉起」的崩溃保护限制 —— 刚被看门狗拉起不到 60 秒的 hotspotd(连同硬件加速兜底)会停到下一轮,切换确认失败、再退避 5 分钟。切换 / 纠偏是有意的重启,不再受这个冷却限制。
- **已退出未回收的进程(僵尸)被当成还活着**:按 pidfile 和按名字找进程两处都会认僵尸,被 QUIT 的 hotspotd 没被及时回收时不会重新拉起(模拟环境里稳定复现;真机 init 回收快,不常见)。两处都改为不认僵尸。
- **演练开关可能造成两个写者**:「是否演练」原来在每次写盘时查文件 —— 删掉开关到下一轮之间,演练写者会写正式的 `devices.json`;Go 版是写者时残留开关,正式文件反而没人写;演练时还会写正式的名字缓存。改为起写者时定死(只在 C 版是写者时才可能演练),演练不写名字缓存。
- **切回 C 版时 Go 的名字解析还可能在写缓存**:停 Go 写者时没等在途的解析(最长约 1.5 秒),停了以后它还会写 `hostname_cache.json`。停写者现在等它们结束。
- **刚接管时最多 30 秒设备表是空的 / 换过 IP 的设备随机报旧 IP**:Go 写者起来后要等 30 秒才第一次全量扫(改为立刻扫);全量扫时同一设备新旧两条 STALE 表项被当成同一时刻,挑哪个看 map 遍历顺序。`neigh` 包现在解析内核的 `NDA_CACHEINFO`(多久前确认可达),按「最近确认」挑新 IP。
- **还不知道热点网卡编号时会收上游网卡的邻居**:编号为 0 在设备表里表示「不过滤」,WiFi 上网时的路由器等会被当成热点设备。编号认出来之前不收事件、每秒重试。
- **热点关了 Go 写者照样每 200ms 醒一次**:看门狗只在热点开着时管它。现在探测到热点没开就停写者(热点再开时重新拉起)。
- **测试不密封**:新加的看门狗测试和原有的「调用预算」测试会读写真实的 `/data/local/hnc`(名字解析路径、Go 写日志、开关文件没重定向;临时路径变量测试结束不恢复),预算测试每个还白等 1.2 秒走真实 socket。全部重定向、注入并恢复。
- **模拟设备场景(T5)重写**:GLM 的版本没在 root 环境跑过 —— 路径没重定向全(看门狗读的是真实 `/data/local/hnc`,所以黑名单、手动名、DHCP 名全对不上)、不等异步名字解析、设备名 `mac_` 不合 simnet 的命名规则、「运行中切换」是脚本自己停起 hotspotd,完全没经过看门狗的切换代码(对 Go 写者的「已停写」检查恒为真)。现在整个场景把模拟目录绑到 `/data/local/hnc`、看门狗走正式路径;新增 `TestM4SimOwner` 用看门狗真实的切换管理器在真进程上走「开机纠偏 → 冷却内 c→go → Go 模式新设备 → go→c」,用两边的写日志确认写者不交错。接进 `run_all`(`test/unit/test_v531_sim_owner.sh`,`HNC_SIM=1` 才跑)。
- **厂商表同步测试会改仓库文件**:不同步时直接重写 `src/dpid/devname/oui_table.txt`(把问题「修好」,下次就悄悄通过;违反「测试不改仓库文件」),且脚本按当前目录找路径。`tools/extract_oui.py` 加 `--out`、路径按仓库定位,测试抽到临时文件再比。
- 其它:hotspotd 在 `--no-discovery` 下日志仍打印「mdns worker: started」(实际没起),改为「skipped」;GLM 原有的 refresh 测试在「起写者立刻全量扫」之后会白过,改成只有 refresh 才返回设备。
- **记下、本版不修**(C 版老问题,v5.32 收尾时再定):C 版 hotspotd 重扫 ARP(开机、用户点「刷新」触发的 SIGUSR1)时,换过 IP 的设备若新旧两条表项都是 STALE,可能报回旧 IP —— 模拟设备稳定复现;Go 版已按内核确认时间挑新 IP。

C 改动用 NDK r27c 交叉编译(arm64 / armv7,不含需要 libbpf 的 BPF 适配器)通过,无新增警告(GLM 的环境没有 NDK)。

模拟设备(本容器,修复后):`run_m4_sim.sh`(C 模式对照,6 步)全过;`run_m4_sim_v531.sh` 场景 2 全字段影子 3 步、场景 3 Go 模式 2 步 + hotspotd 零写入、场景 4 运行中切换 5 步全过(切到 Go / 切回 C 各约 0.5 秒;本场景 Go 写 7 次、hotspotd 写 13 次,无交错)。

---

## [5.30.0-rc2] - 2026-10-08

**预览版 · 液态玻璃界面跟进 iOS 27 的三处可读性改进**(纯前端,不用重编二进制)。

### Changed

- **玻璃浓度可调(清透 ↔ 着色)**:设置 → 外观,选「液态玻璃」风格后出现滑块。往右各层玻璃(卡片 / 底栏 / 顶栏按钮 / 弹层 / 提示)更不透明、文字更清楚,往左更通透;拖动时整页实时预览,松手才保存(本机 `hnc6.glass_tint`,0–100,默认 50)。标准档(50)±3 吸附,数值与旧版完全一致;系统开了「降低透明度」时一律按着色处理。实现:`liquid.css` 各层填充的不透明度 = 标准值 + `--gx-up` ×(到着色的差)− `--gx-dn` ×(到清透的差),两个变量由 `fx.js applyGlassTint` 写在 `<html>` 上,首帧脚本同算法防闪。
- **暗边更深、高光更亮**:液态玻璃的 CSS 描边(`--lg-rim`)外圈细线加深、顶部高光加亮、多一道柔光;Hyalite 真折射元素(底栏 / 透镜 / 顶栏按钮 / 弹层 / 提示)的边缘暗边(`shade`)、边缘反光(`rim`)、CSS 描边(`edge`)各加一档 —— 玻璃和背后内容分得更开。
- **滚动时顶栏变统一实底**:液态玻璃顶栏原来是渐隐的模糊边缘,内容滚到下面时文字会透出来。现在大标题收起后(滚过 56px;关了大标题动效则 8px 起),20px 内过渡成一条统一底色的实底顶栏 + 底部细线;实底那层只在需要时才挂(`.header.hs-on`),平时不多画一层磨砂;简化特效时退成纯色。

### Internals

- 测试:`test/unit/test_v530_frontend.sh` 新增 6 例(浓度 → 变量换算、写 / 删变量、档位名、滑块接线(拖动不存 / 松手存 / 吸附 / 轻震)、CSS 标准档 = 旧版数值且两端不越界、顶栏实底的滚动阈值),在旧代码上都失败。描边 / Hyalite 参数是视觉调参,没有单测;CSS 变量在 Chromium 141 里实测:标准档 / 着色 / 清透三档的卡片、底栏、弹层背景值与设计一致,模拟「降低透明度」时盖过滑块按着色算。
- 新增 `tools/ui_mock/`:把真实 WebUI 打包成一个灌了假数据的单文件预览页(`fake_api.js` 假接口层 + `build.js` 打包 + `check.js` Playwright 冒烟检查),`tools/` 不进模块包。用法 `node tools/ui_mock/build.js <out.html>`。
- 新增 `test/sim/`「模拟设备」测试台:Linux 网桥当假热点、每台假设备是一个独立网络命名空间(真实出现在内核邻居表里),`fake/dumpsys` 冒充 NetworkStack 的 DHCP 记录(可以故意报 `null`),hotspotd 用本机 gcc 编(不带 BPF)在私有挂载空间里跑。`run_m4_sim.sh` 跑 6 步场景(连上 / 换 IP / 离开 / 悄悄离开 / 回来 / 一次连 5 台),每步用 `TestM4Sim`(走看门狗真实的 M4 影子路径)确认 Go 与 hotspotd 一致且都等于场景期望,并检查垃圾名被挡住。首次结果:全部一致;设备离开后 Go(邻居表)约 6 秒发现、hotspotd 约 117 秒(90 秒离线阈值 + 30 秒检查周期);悄悄离开(没流量去找)两边都发现不了。`run_all` 里设 `HNC_SIM=1` 才跑(要 root + 网络命名空间,约 2 分钟)。
- `THIRD_PARTY_NOTICES.md` 补上 Hyalite(`webroot/hyalite.js`,MIT,VII-Cae)—— 液态玻璃的真折射一直用的这个库,文件里有署名和 `LICENSE-hyalite`,但声明清单漏了。

## [5.30.0-rc1] - 2026-10-07

**预览版 · 三个用户反馈的 bug + 迁移 M5 / M4(影子)+ 应用感知 QoS 初版**:先修用户截图里的三个问题(在线时长不准、设备名显示 `null`、「新发现的应用」里全是公共 CDN);守护 dpid 的链条从 4 层收成 2 层;设备发现的 Go 版先影子运行攒对照数据;按应用分优先级做了初版(默认关、逐台开)。

### Fixed

- **「今日在线 1 小时」不准**:看门狗原来每 ~55 分钟采样一次,httpd 一行算 1 小时 —— 刚连上 5 分钟、正好赶上采样的设备就显示 1 小时。现在热点开着时每 5 分钟采样(进程内读 `devices.json`,不起 sh)、按分钟累计(本次记的分钟 = 距上次采样的间隔,首次 5、上限 10,Doze 拉长轮次时不少记;跨零点按零点拆到两天),每 ~55 分钟或跨日落一行 `{"t","day","mac","m"}`,看门狗正常退出时把没落盘的写掉。httpd 有 `m` 按 `m` 算、旧行按 60 算(历史数据不变);`/api/online_hours` 新增 `online_min`,`hours` 改为分钟 / 60 向下取整。界面不足 60 分钟显示「N 分钟」。
- **设备名显示 `null`**:有些设备 DHCP option 12 / mDNS 上报的就是字符串 `null`。统一一张垃圾名表(`null` `(null)` `nil` `none` `(none)` `undefined` `unknown` `localhost` `localhost.localdomain` `*` `-`、空串、纯数字,大小写不敏感),四处都挡:hotspotd(写缓存 / DHCP 解析 / mDNS 结果,旧缓存里的也不回放)、dpid(`cleanHostname`;option 12 是垃圾名时还能退到 option 81)、httpd(输出设备列表前挡存量;MAC 合并建议不把一堆 `null` 当同名)、前端名字兜底链。手动改的名字不过滤。Go 侧只有一份实现(`hnc.io/dpid/hostname`),C / Go / 前端三份名单有一致性检查。
- **「新发现的应用」把公共 DNS / CDN 当应用**:截图里的 `alibabadns.com`(被起名「Apple 旗下应用」)、`cdngslb.com`(「网易云音乐」)、`qtlcdn.com`(「好游快爆」)、`ksyuncdn.com`、`lanniao.com`、`wechatpay.cn`、`tencentcos.cn`。
  - 新名单 `data/dpi_rules.d/shared_infra.txt`(随规则目录同步;支持 `cdnhwc*.com` 这类按标签通配);
  - dpid:名单命中、或「24 小时内 ≥3 台设备访问且与 ≥4 个互不相关的组共现」(频度兜底,不靠名单)的域名不参与合并、不单独成组、不当组名,只作为别的组的附属证据(界面标「公共服务」);频度判定落盘、重启后保留 7 天;
  - httpd:同一份名单再过一道,剔完没有自己域名的组不显示 —— 升级前已在列表里的这些组直接消失,不用手动忽略;起名证据收紧:证书只有在 SAN 覆盖探测的主机名、且该主机仍属于本组时才算(否则说明原因,后台对新目标重新取证书),共享域不参与「本机 App」/ 证书兄弟域;识别自评与线上一致地排除名单。

### Changed

- **dpid 守护链 4 层 → 2 层(迁移 M5)**:开机只选 C `hnc_launcher`(不能用就直接由看门狗管 dpid,不再选 shell guard / Go supervisor),C launcher 拉起 / 重启 dpid,Go 看门狗盯 launcher;`service.sh` 的哨兵不再判 dpid / launcher(只留看门狗兜底和升级回滚观察)。「launcher 坏了 → 直拉 dpid」的救命路径搬进看门狗(行为照抄;另外同时看 `launcher.log`,且日志要是最近 10 分钟写过的,几天前的旧 abort 不再触发)。判活一律 pidfile + `/proc/<pid>/cmdline`(pid 被复用判死),拉起有冷却,连续「拉起后马上又死」冷却翻倍到 8 分钟封顶。开关:建 `run/wd_m5.disabled` 退回 v5.29 三选一(哨兵每轮读;开机选择下次开机生效)。shell guard / Go supervisor 源码保留一版。

### Added

- **设备发现 Go 影子(迁移 M4 第一步)**:新包 `src/dpid/neigh`(netlink 邻居表 dump / 订阅,纯 syscall,按网卡用户态过滤)。看门狗每 5 分钟用它读热点网卡的邻居表,与 hotspotd 的 `devices.json` 比对(多 / 少 / IP 变化,同一差异连续 2 轮才计),计数进 `watchdog_actions.json` 的 `m4_checks` / `m4_mismatch`,自检「看门狗动作」行显示;明细写 `run/m4_shadow.json`。不写 `devices.json`、不替换 hotspotd 任何功能。开关:`run/wd_m4_shadow.disabled`。
- **按应用分优先级(应用感知 QoS 初版,默认关、逐台开)**:设备「更多控制」里的开关。开启的设备在它的下行 class 下挂 3 个子 class:实时(游戏 / 通话)> 交互(视频 / 浏览 / 认不出的)> 后台(下载 / 更新 / 云同步),rate 按 50 / 35 / 15 分、ceil 不变 —— 设备总限速不变。分档依据是 dpid 已有的识别类别(只读)。档位用 connmark 空闲的 bit 21–22,只用 `set-xmark` 改这两位、不进 conntrack,原有 mark 位含义不变(位分配见 `bin/apply_app_qos.sh` 头注释与 CODEMAP)。只管下载方向;与延迟模拟互斥(两者都占用下行队列)。关闭时 tc / iptables 命令与 v5.29 逐条一致(有对照 v5.29 命令序列的测试)。开着时看门狗每 30 秒对一次:设备集合没变、子 class 都在且按父 class 当前 rate 分得对就不碰 tc(改了设备限速会按新 rate 重分),识别出的 IP 变了只重建 iptables。

### Internals

- 看门狗新增动作记账名 `m5_spawn_launcher` / `m5_spawn_dpid` / `m5_rescue`;`watchdog_actions.json` 新顶层字段 `m4_checks` / `m4_mismatch`。
- 新测试工具:`test/js/extract_fns.js`(从 `webroot/js/*.js` 抽真实函数在 node 里跑)、`test/golden/tc_manager_v529_cmds.txt`(v5.29 命令序列,`UPDATE_TESTDATA=1` 才重新生成)、C 侧 `daemon/hotspotd/test/test_hostname_junk.c`(本机 cc 编译运行)。
- 预算测试:动作记账落盘改到临时目录(原先会试着写真实 `/data/local/hnc/run`)。
- 已知未改:「新发现的应用」起名的「启动指纹」来源从 v5.28 起没生效过(取组内域名时按字符串取,而 `domains` 是对象数组);改了会新增一个起名来源,本版不动,记为待办。
- C 改动(hotspotd)本机只用 host gcc 编译 + 跑了单测(另外 3 个已有 C 测试本机编译运行全过),没有用 NDK 交叉编译,交给 CI。

## [5.29.0-rc1] - 2026-10-06

**预览版 · 原生化 + 可靠性**:这一版把 v5.26 实测的「每轮起 sh」开销收掉(看门狗四项检查 + 两个常驻 shell 循环改 Go 调度),并给「刷了坏包」和「不同 ROM 兼容性」两个老大难配上自动回滚与一键脱敏报告;DPI 改动第一次有了录制/回放的自动化回归。

### Added

- **看门狗检查原生化(M2)**:probe / check_health / httpd drift / uplink 四项的「判断」搬进 Go(新 `nlroute` 包纯 syscall 只读 netlink,`native.go` 逐分支对应 shell 语义并注明行号);「动手」仍走 shell。原生全绿时 sh 调用 ≤ 70 次/小时(v5.28 为 120)。probe 与 check_health 每 30 分钟跑一次 shell 版对照,不一致以 shell 为准并计 `native_mismatch`(连续 3 次该项退回 shell)。开关:`run/wd_native.disabled`。
- **offload / clsact 改 Go 调度(M3)**:两个常驻 shell 循环由 Go 看门狗的 `offload_sched.go` 调度(plan 动作 + 早醒条件 + 门控缓存 60 秒 + `hnc_clsact_ctl check` 直接 exec),常驻进程少 2 个。`service.sh` 写 `run/offload_guard.owner=watchdog` 后 shell 守护让位。开关:`run/wd_m3.disabled`(下次开机生效)。
- **升级自检 + 自动回滚**:升级时把旧运行目录打包到 `.prev/`,开机后 10 分钟观察期(哨兵 shell 每轮查 httpd 活着 + 8444 在听 + 看门狗活着,不依赖 curl/nc);连续 6 次起不来或崩溃重启 ≥ 5 次自动退回上一版、钉住坏版本(换新包自动解钉)。WebUI 顶部横幅告知 +「知道了」;自检新增「升级状态」行。只看核心进程,不看网络规则。开关:`data/rollback.disabled`。
- **兼容性报告**:action `compat_report` 一键导出脱敏 JSON(模块版本/机型/内核/root 方案/能力布尔/自检状态计数/看门狗动作摘要),白名单式收集,夹具断言 MAC/IP/SSID/密码/IMEI/token 搜不到。
- **流量录制 / 回放(DPI 回归)**:`capture_record {minutes}`(1~30 分钟,单文件 20 MB 上限,只录 DNS / TLS ClientHello / QUIC Initial / HTTP 请求头事件的原始包)→ `exports/` 里的 pcap;新命令 `dpid_replay` 读 pcap 送进同一套解析函数输出事件 JSON,合成 pcap 的期望输出进 `go test`(以后改解析器,输出变化必须同时更新期望文件)。界面明示:录制内容包含连接设备访问的域名,只存本机、请勿随意分享。

### Changed

- 动作记账新增 `offload_guard_plan`(调度走动作体系)与 `native_mismatch` 顶层字段(对照机制)。

### Fixed

- **审查修复**(rc1 合入前):
  - **回滚整块没生效**:快照 + 钉住检查被插进了 `service.sh` 文件头的注释中间(在 `MODDIR` 和函数定义之前),开机根本执行不到;而且就算放对,`post-fs-data.sh` 每次开机都比 `service.sh` 先把模块文件拷进运行目录 —— 打进 `.prev` 的已经是新版,钉住也挡不住它把坏版本拷回来。快照与钉住检查移到 `post-fs-data.sh` 的拷贝之前(钉住时跳过 bin / api / webroot / httpd 的同步),`service.sh` 同步前再调一次(同版本是空操作,只为钉住时跳过同步)。补了在沙箱里真跑 `post-fs-data.sh` 的测试。注:从 v5.28 升上来的这一次还没有版本记录,不做快照;从 v5.29 往后的升级才受保护。
  - 回滚的「崩溃重启」计数:观察期第一轮把 httpd / 看门狗的 pid 都当成一次重启(+2),之后再有 3 次正常重启(如热点 IP 变化让 httpd 重绑)就误回滚。首次看到的 pid 只当基线;pidfile 暂时缺失时保留上一个 pid。
  - 回滚记录的 from / to 写反,横幅与自检显示成「检测到 v5.28 启动失败,已退回 v5.29」,且因为 action 字段永远非空,回滚成功也追加「本次仅记录,未回滚」。现在 from = 启动失败的新版、to = 退回到的上一版,横幅显示版本名(5.29.0-rc1 而非 5290001),按 rolled_back / recorded_only / no_snapshot 分别措辞,并补上文档要求的「导出诊断包」按钮;新的回滚记录会清掉上一次的「知道了」。回滚恢复文件后补 `chcon system_file`(ColorOS 上 Go 进程 exec system_data_file 报 EPERM)。
  - 原生检查 `nlroute`:内核 RTM_GETQDISC dump 不按请求的 ifindex 过滤、回的是全部网卡的 qdisc —— 别的网卡上的 htb 会让热点口「看起来有 htb」,真丢了也查不出来。按 tcm_ifindex 在用户态筛(同 iproute2)。
  - 原生检查的「连续 3 次不一致退回 shell」从没生效:主循环用 `natUse("health")`,退回记在 `"check_health"` 键上。对照那一轮也没按文档「以 shell 结论为准」;原生判不了时到了对照点还会把 shell 跑两遍、拿 shell 跟 shell 比。均已修,并补了驱动真实主循环的测试(旧代码下失败)。
  - 原生 probe 只认 5 分钟内的 `run/iface_detect.json`(文档要求),不再回退到没有时间戳的 `hotspot_iface`。上行检查与 shell 一致:`ingress` 与 `parent ffff:` 两种写法任一看到 mirred 即可(rc1 只在第一种报错时才试第二种,ColorOS 上第一种可能 rc=0 但输出为空)。
  - 预算测试读的是真实 `/data/local/hnc/run` 和本机网卡(不密封),在开发机上 `TestBudgetActiveHealthy` 失败(62 > 60);改为全部注入。
  - M3 clsact 修复从没执行过:`runScriptFn` 把「脚本 repair 网卡」拼成一个参数,sh 去找带空格的文件名。门控补上「pref 1 被上行 mirred 占用就不要」(旧 shell 守护此时直接退出;rc1 在 on 模式 + 上行限速下每 10 秒起一次 sh)。`run/wd_m3.disabled` 打开后 `service.sh` 删掉上次开机留下的 owner 文件,否则 shell 守护一看 owner 就退出、没人跑 offload 兜底。shell 测试「apply 不把守护拉回来」在测试模式下新旧代码都通过(测试模式从不真起进程),改为可失败的写法。
  - 流量录制:Chrome 带 X25519MLKEM768 的 ClientHello 必然拆两段,首段在重组完成前不产出事件 —— rc1 只录产出事件的包,录下来的文件回放永远拼不出来。现在解析器给「已挂进重组表的握手首段」(TCP ClientHello 首段 / QUIC Initial 未凑齐)打标记,录制器一并录下;补了录制 → 回放的端到端测试。请求文件里的分钟数从没生效(先删文件再读,恒为 10 分钟);20 MB 上限改在写盘协程里硬卡;停止时把已入队的包写完、等搬运完成(测试不再靠 sleep);没在录时 `Offer` 只做一次原子读(rc1 每个包都加锁);空闲时 10 秒看一次请求文件(原 2 秒);没在录时点「停止」留下的 stop 文件不再把下一次录制直接取消;界面补「停止录制」按钮,点开始后等 dpid 接手期间不再立刻显示「未在录制」并停止刷新。
  - 回放回归测试原来把解析器「什么都没认出来」锁成了正确答案:合成 ClientHello 的 SNI 扩展多了 2 个字节,`dns-tls` 的期望输出只有一行 DNS,`fragmented-ch` 是空文件;测试每次运行还会重写仓库里的 pcap。合成器移到 capture 包复用现成的报文构造器,覆盖单段 TLS 1.3、分段 ClientHello 重组、QUIC v1 Initial(RFC 9001 向量)、跨两个 Initial 的 QUIC ClientHello、ECH 外层;默认只校验文件与生成器一致,`UPDATE_TESTDATA=1` 才写;另加「期望文件必须包含关键事实」的底线测试。
  - 兼容性报告的模块版本在真机上恒为空(运行目录里没有 `module.prop`),改用编译期注入的版本号。
  - 4 个改动过的 Go 文件 gofmt 不干净,已格式化。
  - 文档更正:shell 对照只覆盖 probe 与 check_health(httpd drift / uplink 判断不一致时本来就交给 shell);原生检查的开关是文件 `run/wd_native.disabled`,设置里没有开关。

## [5.28.0-rc1] - 2026-10-05

**预览版 · 防线 + DPI 自学习**:这一版做两件事。**A 防线**:把 v5.26 / v5.27 两次真机事故(热点空转 530 CPU 秒/小时、`tc_uplink_healthy` 静默 127 没人发现)以及更早的进程风暴,各变成一道带回归测试的防线。**B 自学习**:「新发现的应用」的聚类准确率终于有数字(纯度 / 完整度),新应用自动起名有建议与依据,规则库认不出的连接能按流量形状猜大类,前台模型输出「人在用 / 在看 / 后台」的节拍。**B 部分全部影子运行 —— 只算、只展示,不改任何识别结果。**

### Fixed

- **审查修复**:
  - 好几个 Go 文件(看门狗 `main.go` / `duties.go` / `power.go`、httpd `power_sched.go` / `flow_shape.go` / `api_conn.go` 等)的缩进 Tab 被编辑器整体换成了空格,diff 看起来改了两千多行;已用 gofmt 还原(这些文件基线本来是 gofmt 干净的),真实改动只有一百多行。
  - 动作记账「最近 1 小时」的统计口径:整点小时桶 + 只收起点在窗口内的桶 → 例如 11:05 只统计到 11:00 以后的 5 分钟,自检的「调用偏多」「1 小时内出现 127」会严重少算。改为 10 分钟桶、与窗口重叠即计入;原测试把这个少算当成了正确答案,一并更正。
  - 流量形状分类器线上永远不出预测:建实时特征表时跳过了「没有规则类别」的连接 —— 而这正是要预测的对象。没有类别只是不进训练,照样进实时表;补了端到端测试。
  - 看门狗启动后的第一轮不再立刻跑日志轮转 / 清理过期规则(与 v5.28 之前一致)。
  - 老坑检查发现几处真机上的 BRE `\|`(toybox 不认):`hotspot_autostart.sh` 读开关与判断热点是否启动成功、`hnc_dpid_guard.sh` 读 JSON 布尔值、`debug_bundle.sh` 的进程列表 —— 改成 `grep -E` / `sed -E`,从白名单里移除;剩下的白名单项只有 CI 专用脚本和一处误报。
- **动作失败不再被吞掉**(A2):看门狗 `runAction` 的返回值此前被 `_ =` 丢弃,`tc_uplink_healthy` 一直 exit 127(脚本里调的命令不存在)拖了好几个版本没人发现。现在每次调用记账(次数 / 失败 / 退出码 / 耗时,24 小时桶),每分钟原子写 `run/watchdog_actions.json`;`/api/power` 转出;自检「进程与资源」新增「看门狗动作」行:任何动作 126 / 127 / 超时 / 64(找不到命令 / 函数 / 未知动作)一小时内有失败 → 警告并列名;合计 > 400 次/小时 → 警告「看门狗调用偏多」。失败分类表:probe_hotspot 1(热点没开)、check_health 1 / 2(规则丢 / 锁忙)、is_doze 1 是正常业务结果。
- **热点空转耗电的 Go 侧根治**(A1):v5.27 只修了 `capability_probe` 的 shell 节流,Go 看门狗每轮(60 秒)仍然 fork 一次它、还外加 `httpd_drift` / `tc_uplink_healthy`(也各 851 行脚本)。现在:能力探测节流搬进 Go(启动首轮 / 网卡变化 / ≥ 6 小时);健康且不在恢复期时 httpd_drift 5 分钟一次、tc_uplink_healthy 3 分钟一次(不健康 / 刚恢复照旧每轮);外部调用点全部收拢为可注入变量,配 `budget_test.go`(假时钟 + 假动作计数):热点空转合计 ≤ 300 次/小时(旧口径 530 CPU 秒的调用面),网卡切换迁移恰好 1 次,恢复窗口规则不变。旧代码跑这套测试会失败(能力探测 60 次/小时、网卡切换 59 次)——「改动前会失败」已实测留证。
- **哨兵不再用 ps 判断进程**(A3):v5.8.8 进程风暴、v5.25「看门狗未运行」误报,根因都是 `pidof + ps -ef | awk` 判活 —— ColorOS 的 ps 只显示短名字(没有完整路径、PPID 也不是 1),哨兵误判「watchdog 死了」每 30 秒多拉一个。现在 `find_live_watchdog_pid` / `dpid_alive` / `launcher_alive_count` 先认 pidfile + 读 `/proc/<pid>/cmdline`(参数恰好是关键字或以 `/关键字` 结尾才算命中,与 Go `findLiveByCmdlineSub` 同口径);pidfile 失效(进程死 / pid 被复用)才退回原 pidof / ps 兜底。行为测试 11 个用例,mock 当年 ColorOS 的 ps 输出。
- **老坑自动检查**(A4):五条 lint 规则(时区 `tzlocal` / toybox grep 的 BRE `\|` / 新增 `pidof` / `ps|grep` / 告警直写 / json_escape 的 Tab),存量 20 条命中进白名单只拦新增,`bin/ci_preflight.sh` 挂钩,失败即 preflight 失败。13 个行为测试。

### Added

- **「新发现的应用」量化准确率**(B1,影子):把 discover 的共现聚类核心抽成纯函数(`output.ClusterUnknowns`),拿本机带标签样本当一台设备的 SNI 序列复算一遍,真值 = 包名。识别自评新增「新应用发现」块:纯度(每组占比最多的包名,按组加权)/ 完整度(同一包的未知域名聚进同一组的比例)/ 组数 / 枢纽域名,外加三组参数(当前 / 更松 / 更紧)并排 —— **只展示,不自动改参数**。等价性测试证明线上 Discoverer 与纯函数结果一致。
- **新应用自动起名建议**(B2):每个新发现组给「建议名 + 置信度 + 依据」,来源按可信度:本机安装包写死的域名(最强)、启动指纹特征 token 重合 ≥ 2、证书组织名、JA4 家族、主域名(最弱);多来源一致 → 置信叠加到高;两个中等来源名字不同 → 取更可信的并标「有分歧」。每条依据都是人话(「已安装的『快手极速版』里写死了这些域名」)。确认仍需用户点,确认框预填建议名。
- **流量形状猜应用类别**(B3,影子):规则库认不出的连接,`/api/connections` 每行带 `cls_category` / `cls_conf`(七个大类:视频 / 游戏 / 通话 / 音乐 / 下载 / 浏览 / 社交)。模型是纯 Go 手写的分箱朴素贝叶斯,自监督训练:热点上规则库已认出应用的连接当教材(特征只有形状:速率 / 对称度 / 活跃占比 / 变异 / 包长 / 包速率 / UDP / 端口类,**不用 SNI**),30 分钟增量重训,样本池每类 2000 条,模型存 `data/flow_cls.json`。识别自评新增「流量形状猜类别」行:模型准确率 vs flow_shape 手工判类的对照(时间切分:只用今天之前的样本训练,考今天)。
- **交互节拍**(B4,影子):`/api/devices[].fg.engagement` 与前台时间线每段 + 汇总,输出「interactive(人在操作)/ passive(在看 / 在听)/ background(后台)」三态(新建连接 ≥ 6/分钟或突发 ≥ 8/轮 = 操作;下行持续 ≥ 150 kbps 无新请求 = 在看;Bulk / 心跳占比 ≥ 0.8 / < 4 kbps = 后台)。阈值与依据写在常量注释里;本版无真值,只做影子输出 + 测试锁行为,供人工判断分布是否合理。
- **`/api/power` 新增 `watchdog_actions` 段**(随 A2):动作名 → 次数 / 平均耗时 / 失败数,按次数降序,文件 > 3 分钟标 stale。

### Internals

- 看门狗主循环可变状态抽成 `loopState.tick()`(睡眠与 daemon 保活留在 mainLoop);`restoreThrottle` 窗口滚动走注入时钟,才能有预算测试。
- `bin/hnc_proc.sh` 新增(service.sh 引入):`pid_matches` / `pidfile_pid_matches`,`HNC_PROC_ROOT` 可注入。
- `bin/pitfall_lint.sh` + `bin/pitfall_lint.allow` 新增,`ci_preflight` 挂钩。
- 文档:CODEMAP 权威实现表新增 4 行(动作记账 → `runActionFn`;shell 进程判断 → `bin/hnc_proc.sh`;老坑检查 → `bin/pitfall_lint.sh`;流量形状分类器 → `flow_cls.go`);API.md 新增 §26;ROADMAP v5.28 标 rc1、迁移 M1 标完成。

---

## [5.27.0-rc1] - 2026-10-04

**预览版 · DPI 新识别器 + 我的规则包**:把路线图欠下的新识别器(QUIC 传输参数指纹、启动指纹、HMM 前台、规则库扩充)做出来,并加上「导出 / 导入我的规则包」。做之前先修了两个会让「学到的规则」白学的老 bug。**原则:新识别器先影子运行 —— 算出来、记下来、进识别自评对比,默认不改变现有识别结果。**

### Fixed

- **重启不再丢掉学到的规则**(T1):开机同步规则目录时会 `rm -rf` 再从模块复制、只保留 `99-user-custom.json`,于是自动扩展(`_auto_expanded.json`)、新应用晋升(`_auto_promoted.json`)每次重启都没了;在线更新的 `97-online-update.json` 也被删了,但版本号文件还在 →「检查更新」说已是最新、规则却已丢失。同步改由 `bin/dpi_rules_sync.sh` 负责:保留 99 与所有 `_*.json`;97 只在模块版本(versionCode)没变时保留,升级模块后连同版本号文件一起清掉;其余以模块为准。先在旁边的暂存目录准备好再整体换上,任何一步失败运行目录原封不动。
- **热点空转耗电**(真机反馈):热点开着、没有设备时 watchdog 约 530 CPU 秒/小时。原因是 Go 看门狗每轮(60 秒)都调 `action capability_probe`,而它只有 30 秒节流 → **每分钟跑一次完整的能力探测**(建临时网卡 / ifb、逐个加 qdisc、`qdisc_caps.sh`、重写 `capabilities.json`);shell 旧版只在规则恢复时才探测。能力开机后不会变,改为:本次开机测过且同一网卡 6 小时内不重测,网卡变了或刚开机立即重测(`test/unit/test_cap_probe_throttle.sh`)。
- **自动扩展学到的子域名不再被当成「另一个应用」**(T1):自动扩展生成的规则 id 是 `<父id>_autoexp_<后缀>`,而规则 id 就是应用 id,于是统计里出现名字相同、id 不同的两个「抖音」,识别自评也把它判成认错。规则加载器新增「挂靠」:带 `_parent_rule_id` 且父规则存在的规则,后缀并进父规则、自身不再独立存在(链式挂到根;父不存在 / 成环保持独立)。httpd 的应用列表(限时 / 类别封锁)同样挂靠。规则数上限(1024)改为只算挂靠后的独立规则,子规则多了不再把真正的应用规则挤掉。

### Added

- **QUIC 传输参数指纹**(T2):HTTP/3 的 ClientHello 里带 `quic_transport_parameters`,不同网络库给的参数组合不同,比 JA4 更能区分「哪个 App 的网络栈」。dpid 只读 ClientHello 里这一个扩展,规范化后算 `qtp1_<12 位哈希>`(参数排序、GREASE 合并、随机连接 ID 与 UA 原文不入指纹),写进 `dpi_flows.json` 与本机样本(可选字段)。**能改变什么**:只在现有 JA4 指纹学习 / 兜底归属内部把 QUIC 连接分得更细(先查带 QTP 的指纹、不可用再回落旧指纹),门槛不变(纯度 ≥ 90% 等),不新增归属来源。识别自评新增 QUIC 一行(含传输参数 vs 仅 JA4)。
- **启动指纹(影子运行)**(T3):App 冷启动的头几秒按固定套路连一串域名,一组域名一起出现就能认出是哪个 App。用本机样本学习(30 分钟最多一次、只在本机抓包开着时、增量读),在热点设备的 ClientHello 序列上产出「启动事件」。**能改变什么**:只产出事件供前台 HMM、识别自评与调试接口(`/api/dpi_startup`),**不改任何连接的归属 / 限速 / 限时**。识别自评用按天交叉验证给出切换识别率与事件准确率(不拿训练数据考自己)。
- **HMM 前台(影子运行,可切换)**(T4):新的前台识别引擎(隐马尔可夫在线滤波):一次偶然的流量尖峰压不过一直在用的那个,启动事件这种强证据能当轮切换。**默认仍是经典引擎**,新引擎只在后台算、记对比统计(来回跳次数、短于 30 秒的段、两者一致率,`/api/fg_compare`);在「设置 → 应用识别 → 前台识别引擎」切到「新(实验)」后,设备卡的「正在用」与前台时间线改由新引擎决定。**连接归属、限速、限时一律不变**(前台只用于显示与时间线)。
- **规则库扩充**(T5):用开源域名清单 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)(MIT,commit `2c892a6`)生成新 bucket `46-v2fly-a.json`:**应用数 189 → 417(新增 228 个应用)**,另有 61 个已有应用补充了 1682 个域名后缀(以挂靠方式并入,不改原规则)。只映射「一个清单 = 一个 App」的清单,公司级大清单不映射;和现有规则冲突的后缀(多为 CDN 子域)全部跳过。识别自评的标准答案对照表 60 → 80 个包。许可见新增的 `THIRD_PARTY_NOTICES.md`。
- **导出 / 导入「我的规则包」**(T6):设置 → 应用识别 →「我的规则包」。把这台手机自己学到的(自动扩展、新应用晋升、学到的指纹、启动指纹)和你自己加的(自定义规则、识别纠正)打包导出,可备份、可分享给另一台 HNC,导入后立即生效。**隐私边界**:包里只有域名后缀、指纹和应用名,**不含**模块自带规则、任何设备的 MAC / IP、UID、包名、设备散列、秒级时间(只有日期);IP 类纠正不导出。导入当不可信输入处理:逐项校验,条数超限整包拒绝,**和本机规则冲突的条目一律跳过**(防止别人的包把微信这类关键域名挂到被限时的应用上);导入的内容可以一键清除。

### Internals

- 新文件:`bin/dpi_rules_sync.sh`、`src/dpid/output/qtp.go`、`daemon/hnc_httpd/startup_fp.go`、`fg_hmm.go`、`rulepack.go`、`tools/import_v2fly.py`(+ `tools/v2fly_map.json`)。
- 新接口:`/api/dpi_startup`、`/api/fg_compare`、`/api/dpi_rulepack`;新动作 `dpi_fg_engine`、`dpi_rulepack_export`、`dpi_rulepack_clear`;`/api/dpi_eval` 新增 `quic`、`startup` 段;`/api/dpi_fp` 每条新增 `qtp`。详见 `docs/API.md` §25。
- 新持久化文件:`data/startup_fp.json`、`data/dpi_experiment.json`、`run/fg_compare.json`、`etc/dpi_rules.d/_imported.json`、`data/fp_imported.json`、`data/startup_fp_imported.json`、`etc/.rules_sync_module_version`。已有格式只加可选字段(`dpi_flows.json` / `label_samples` / `fp_learned.json` 的 `qtp`),旧文件照常读。
- 不新增常驻循环:启动指纹学习与 HMM 都挂在 app_usage 每轮上;对比统计随前台时间线每分钟落盘。

---

## [5.26.0-rc1] - 2026-10-04

**预览版 · 去重收口**:v5.25 排查看门狗时发现,好几块功能同时存在 2~5 份实现(Go / shell / C 各写一份),以前只改其中一份,导致功能在真机上悄悄失效。本版目标:**每块功能只留一份「权威实现」,其余要么删掉、要么改成调用它**。不加任何新功能。

### Changed

- **月用量口径统一**(T4):设备卡「本月」、配额进度条、月度配额告警此前是三个不同数字(分别按防火墙计数器/计费月、DPI 历史/自然月、DPI 增量/自然月统计)。现在统一为 limitCtl 的同一口径(计费月起算,取防火墙累计与 DPI 合计的较大值),`/api/usage_month` 顶层新增 `period_start`。注意:设备卡「本月」从本版起按**计费日**起算,计费日不是 1 号的用户会看到数字与旧版不同。**全局月度配额告警改为按计费日起算**(此前是自然月),与设备配额提醒一致;单独设置了设备配额的设备按自己的配额提醒,不重复发全局告警。
- **/api/proc_health 改为 Go 实现**(T3):JSON 字段与 shell 版完全一致,但不再依赖 `ps -ef` 扫描(Android toybox 的 ps 会丢带完整路径调用的进程,是 rc30.8「dpid 明明在跑却报未运行」的根源)。`bin/rc17_process_health.sh` 删除,诊断包改为内嵌 httpd 生成的同一份快照(`run/proc_health.json`)。

### Fixed

- **自检不再误报进程未运行**(T3):httpd 自检的 pidof 兜底在 Android 上不可靠(toybox pidof 会丢进程),统一改走 `/proc` 扫描(共享包 `procfind`),自检 / 功耗 / 运行状态三处用同一份查找逻辑与同一张进程定义表(`procfind.Spec`),进程健康用同一次 /proc 扫描计数。
- **dpid 不再绑错网卡**(T5):dpid 侧三处各自探测热点网卡(两处只读 `run/hotspot_iface`,一处带写死的候选名表),ROM 升级后可能各猜各的。现在统一优先信 `hnc_iface.sh` 的权威探测结果(`run/iface_detect.json`,10 分钟内新鲜),全部失灵才各自扫描兜底。
- **审查修复**:
  - 自检的进程扫描关键字是裸 `hnc_dpid`,会把 `hnc_dpid_guard.sh` / `hnc_dpid_supervisor` 当成 dpid(dpid 已死仍报「在跑」)。进程定义收成一张表 `procfind.Spec`(取真机验证过的功耗统计那份),自检 / 功耗 / 运行状态都从这里取;自检只在 pidfile 失效时才扫 `/proc`。
  - `/api/usage_month` 只在被请求后 5 分钟内触发 DPI 下限计算,而下限每 15 分钟才刷新一次 → 多数时候落到回退路径(自然月),三处数字仍对不上。改为:请求后下一轮 tick 立即计算,保持 30 分钟;回退路径也按计费月起算。
  - 全局月度配额告警先去重再查主机名(已告警的设备不再每分钟读一次 devices.json)。
  - `hnc_dpid_guard.sh` 的 `json_escape` 被编辑器把 Tab 换成了两个空格(状态消息含 Tab 时 JSON 非法),已还原并加回归测试。
  - 打包检查改为真正拒绝包里的旧 `bin/hnc_json_c`(原先直接打印 ok)。
- **时钟可信判定三处合一**(T6):httpd / shell / 看门狗三份「≥2025 且不落后高水位 600 秒」规则统一为共享包 `clockhwm`(httpd 侧 2025 边界从本地年份改为 UTC,与另两处完全一致)。

### Removed

- **看门狗只留一个主循环**(T1/T2,基线已含):shell 版 `watchdog.sh` 的旧主循环删除,真机只跑 Go 版;dpid 守护由 `run/dpid_launcher.choice` 指定的「当前守护者」负责,选定后其他人不再插手。
- **告警写入只留一个函数**(T7):往 `run/alerts.jsonl` 追加的 5 份副本统一为 `alert.Append`(带文件锁),httpd 与看门狗并发追加不再有交错风险。
- **未上线的 C 版 JSON 工具删除**(T8):`hnc_json.c` / `build_hnc_json.sh` / `hnc_json_c_status.sh` 及 `bin/hnc_json` 里全部「先试 C helper」分支 —— CI 从未编译、刷机包里从未有过 `bin/hnc_json_c`,纯死代码。

### Internals

- 新增共享包:`src/dpid/procfind`(进程检测)、`src/dpid/ifacehint`(热点网卡)、`src/dpid/clockhwm`(时钟可信);`src/dpid/alert` 导出 `Append` 及若干辅助函数。详见 `docs/CODEMAP.md` 新增的「权威实现表」。

---

## [5.25.0-rc2] - 2026-10-03

**预览版 · 看门狗专项**:界面一直显示「watchdog 未运行」,排查后发现看门狗其实在跑,但 Go 版看门狗(真机实际运行的版本)与 shell 版之间有多处功能缺失。

### Fixed

- **「watchdog 未运行」误报**:运行状态用 `ps -ef | grep -c '...\|...'` 计数,Android 的 toybox grep 不认 `\|` 交替,恒为 0。现在按 `run/watchdog.pid` + `/proc/<pid>/cmdline` 判断,并显示 pid、是否 shell 兜底版、Go 版心跳是否超过 120 秒未更新(超过显示「可能卡住」)。分析页「进程健康」里的 watchdog 计数同样只数 shell 版,一并修正。
- **Go 版看门狗没有设置本地时区**(Android 上 Go 默认 UTC):定时开关热点的时段边界、告警免打扰时段都会差 8 小时(东八区)。
- **在线时长从未采样**:rc30 把主循环搬到 Go 时漏掉了每小时的在线设备采样,「在线时长」统计在 Go 版下恒为空。补上(格式与 shell 版相同,时钟不可信时不写)。
- **流量统计采样过于频繁**:Go 版每轮(60 秒)都跑一次 `stats_sample.sh`,设计值是 300 秒(热点开着但没有设备 900 秒),多跑了约 5 倍。
- 功耗统计里的看门狗改名为「watchdog(含它拉起的脚本)」,pidfile 失效时按 `hnc_watchdog` 查找。

### 说明:为什么有两个看门狗

- `bin/hnc_watchdog`(Go,rc30 起):真机实际运行,负责主循环、状态机、进程保活;具体的 iptables / tc 操作仍调用 `watchdog.sh action <名称>`。
- `bin/watchdog.sh`(shell):Go 二进制缺失时才整体运行的兜底;同时是上面那些操作的「函数库」。
- v5.12 的定时开关热点、v5.22 的省电、v5.10 的在线时长只写进了 shell 主循环,所以在 Go 版下没生效;rc1 和本版已补齐。计划在 v5.29 移除 shell 主循环,只保留被调用的函数,避免两边再分叉。

---

## [5.25.0-rc1] - 2026-10-03

**预览版 · 省电 + 时钟修复 + 识别自评修正**。按 v5.24.0-rc2 真机自检修复:热点未开时功耗约 359 CPU 秒/小时(watchdog 占 232 秒)、「时钟不可信,按天统计已暂停」、识别自评准确率显示 0%。

### Changed

- **热点未开时 watchdog 休眠,由网卡事件唤醒**(`src/dpid/cmd/hnc_watchdog/power.go`):真机跑的是 Go 版 watchdog,而 v5.22 的「热点未开放慢」只写进了 shell 版,从没生效 —— Go 版每 10 秒 fork 两次完整的 watchdog.sh(探测热点 + 去重检查),每 30 秒再 fork 一次问 Doze。现在:
  - 订阅内核网卡 / IPv4 地址变化(netlink),**开热点时内核主动通知,约 1.5 秒内开始初始化**,不再靠轮询;
  - 热点未开(httpd 的 activity 新鲜可信)时兜底探测从 10 秒放宽到 120 秒;hotspotd 去重检查改为 10 分钟一次;亮屏 / 有界面时不再问系统是否 Doze;心跳 5 → 20 秒;
  - 按应用限速的 30 秒重建在热点未开时暂停(开热点后 30 秒内恢复);改限速后的即时重建检查从每秒一次改为每 3 秒;
  - 热点开着时的规则健康检查、规则恢复、IPv6 同步、统计采样节拍**不变**;activity 不新鲜(httpd 挂了)时一律按旧间隔。
- shell 版 watchdog(无 Go 二进制时的兜底)同步:热点未开时最长 120 秒一轮,每 10 秒仍用内建命令早醒检查。
- **本机前台探测自适应**:前台应用没变时 10 秒 → 逐步放慢到 60 秒,一变化立即回到 10 秒;熄屏不探测。

### Fixed

- **定时开关热点 / 只在充电时开热点在 Go 版 watchdog 下从未执行**(v5.12 起该功能只在 shell 版里调用)。现在 Go 版在时段边界时刻精确唤醒执行,充电模式每 60 秒检查,两项都没开时不运行。
- **「时钟不可信,按天统计已暂停」长时间不恢复**:时钟曾跑到未来时会被记成「高水位」,之后正常时间反被判为回拨;原来的自愈要「httpd 进程连续运行 6 小时」,重启就重新计。现在:
  - 系统开着「自动确定日期和时间」且开机满 10 分钟 → 直接信任系统时间并重置高水位;
  - 未开自动时间时,6 小时自愈按开机时长计,httpd 重启不清零;
  - 自检「时钟守护」显示重置原因与原高水位。
- **识别自评准确率 0%**:
  - 规则库读错位置(读 `data/`,真机运行时在 `etc/dpi_rules.d`)→ 名字显示成 ID、系统 / 广告 / SDK 类命中没被排除;
  - 包名不在对照表里的样本(多为系统应用,没有标准答案)被一律算错 → 现在只算覆盖率,不算准确率,单独计数 `unlabeled`;各方法增加「可判样本数」`judged`;
  - 没有可判样本时准确率显示「—」而不是 0%;长 ID 换行显示。

### 需真机验证

- 热点关闭一段时间后「自检 → 功耗」的 CPU 秒/小时与唤醒次数(目标:热点未开 < 30 CPU 秒/小时);开热点后限速规则是否 2 秒内生效;定时开关热点是否按时触发。
- 「时钟守护」在开着自动时间、开机 10 分钟后是否恢复可信。

---

## [5.24.0-rc2] - 2026-10-02

**预览版 · 识别自评上线**:用本机自己的流量当「标准答案」,在 设置 → 应用识别 → **识别自评** 里看到 HNC 识别的覆盖率、准确率、最常认错 / 认不出的应用。仍然**不改变任何识别结果、限速或封锁行为**。

### Added

- **本机前台记录**(`self_fg_truth.go`):开启「追踪本机应用流量」且亮屏时,每 10 秒读一次前台应用,只在变化时记到 `run/self_fg.YYYYMMDD.jsonl`(保留 7 天),供 v5.25 的前台评估使用。读取方式为 `dumpsys activity activities`,失败退回 `dumpsys window`;读到目标行就结束进程,不整份读完(全量输出可达数 MB)。
- **包名 → 应用对照表**(`data/pkg_app_map.json`,60 条,`tools/build_pkg_app_map.py` 生成,支持 `--check`)。
- **识别自评**(`dpi_eval.go`,`GET /api/dpi_eval?days=1|7[&refresh=1]`,动作 `dpi_eval_clear`):按样本分别统计 规则库 / 指纹 / IP 归属 / 综合 的覆盖率与准确率,按应用汇总,列出最常认错与最常认不出的应用(附最常见域名),以及前台记录概况;结果缓存 10 分钟,写 `run/dpi_eval.json`。
  - IP 归属只能认出「哪家公司」,只统计覆盖率;规则库认成广告 / 统计 SDK / CDN 的样本不计入规则预测(那是第三方服务,不是认错 App),单独计数 `sdk_samples`;
  - 系统应用流量的跳过数来自 dpid 的计数快照。
- **设置 → 应用识别 → 识别自评** 面板:样本数 / 覆盖率 / 准确率 / 涉及应用、各方法明细、最常认错 / 认不出、前台记录;未开启时可一键开启;可清除样本。
- T2–T5 代码由外部 AI(Qwen)按 `docs/WORK-v5.24.md` 编写,经审查后合入。

### Fixed(审查时修正)

- 评估把规则库认成广告 / SDK / CDN 的连接算作「认错」,会让准确率偏低、「最常认错」被「抖音 → 穿山甲广告」之类占满。
- 系统应用跳过数恒为 0(采集端已跳过,评估端读不到)。
- 「清除样本」后 dpid 仍向已删除的文件写入,直到第二天才恢复;现在 1 分钟内自动新建文件。
- 前台探测每 10 秒完整读取 dumpsys 全量输出(耗电)。
- 开启本机流量归因后,面板仍显示 10 分钟内的「未开启」缓存;每次展开都强制重算(改为用缓存,「刷新」按钮才重算)。
- 「最常认错」只显示应用 ID;长域名撑出卡片;没有前台记录时直接下结论「系统取不到前台应用」。
- 删除未被启动的后台重算循环(按需计算 + 缓存已足够,更省电)。

### 需真机验证

- ColorOS 16 上 `dumpsys activity activities` 能否取到前台应用(面板「前台记录」会显示取数方式);样本与评估数字是否合理。

---

## [5.24.0-rc1] - 2026-10-02

**预览版 · DPI 3.0 地基第一步:本机标签工厂(只采集)**。开热点的这台手机用自己的流量给自己出「标准答案」,为后续版本量化识别准确率攒数据。本版**只采集样本,不改变任何识别结果、限速或封锁行为**;评分面板在后续 rc 中加入。

### Added

- **本机带标签样本**(`src/dpid/output/label_samples.go`,接入 `self_capture.go`):开启「应用 → 设置 → 追踪本机应用流量」后,本机每条 TLS / QUIC ClientHello 若能按 UID 反查到 App 包名,就记一行「包名 + SNI + JA4 + ALPN + 端口 + 是否 QUIC / ECH + 远端 IP + 规则库命中」到 `run/label_samples.YYYYMMDD.jsonl`。
  - 抓包回调只做过滤和非阻塞入队(队列满即丢弃计数),去重、查规则库、写盘都在后台单协程;
  - 同一 (包名, 域名, 指纹) 10 分钟内只记一次;去重表上限 5 万;按本机时区的日期滚动,保留 7 天;单日超过 20 MB 停写并留 `.capped` 标记;
  - 系统 UID(< 10000)与空包名 / 空域名只计数不采集;每分钟把计数写到 `run/label_samples.stats.json`;
  - 与本机抓包同一个开关,关掉即停止,不产生任何样本文件;只采本机自己的流量,不存 URL / 内容 / Cookie,不上传。
  - 本版 T1 代码由外部 AI(Qwen)按 `docs/WORK-v5.24.md` 编写,经审查后合入;计数快照落盘为审查时补充。

### Changed

- 「追踪本机应用流量」开关的说明补充了样本采集与隐私说明。
- `docs/WORK-v5.24.md` 修正:dpid 的 Go 版本为 1.22;armv7 只做 `GOOS=linux GOARCH=arm` 类型检查(真 armv7 包由 CI 用 NDK 构建)。

### 需真机验证

- 打开「追踪本机应用流量」正常用手机一段时间后,`/data/local/hnc/run/label_samples.<今天>.jsonl` 是否有内容、包名是否正确;对耗电的影响。

---

## [5.23.0-rc1] - 2026-10-02

**预览版 · DPI 二代 + WebUI 点击体验修复与精简**:识别从「看域名」扩展到 TLS 指纹学习、IP 归属、流量形态和前台应用推断,可手动纠正;可选 DNS 接管;点按钮后乱跳、闪回、动画叠加等问题在虚拟屏幕里逐个点击审计后修掉;设置页与设备卡做了折叠精简。

### Added

- **TLS 指纹学习 + 纠正识别**(`fp_learn.go` / `fp_user_rules.go`,dpid `flowfp.go`):dpid 每 10 秒导出近 10 分钟的流(JA4 / 目的地址 / 已知应用),httpd 学习「JA4 + ALPN + 端口类 → 应用」;同一指纹在 ≥2 台设备上见过 ≥20 次(或单设备 ≥50 次)且 90% 以上属于同一应用才启用,14 天半衰期。只在域名看不到(ECH / 直连 IP)时兜底,不覆盖规则库。设备卡「实时连接 → 点一条连接 → 纠正识别」可以手动指定应用(同时记住域名、IP 7 天、TLS 指纹),之后所有设备的同类连接按它算;「设置 → 应用识别 → 识别纠正与指纹学习」可查看与撤销。API:`dpi_correct` / `dpi_correct_list` / `dpi_correct_del`,`GET /api/dpi_fp`;`/api/connections` 每行带 `app_src`(user / rule / name / fp / seed)、`app_conf`、`ja4`。
- **IP 归属库**(`data/ip_owner.bin`,45 家机构,由 `tools/build_ip_owner.py` 从公开 ASN 数据生成):认不出应用的连接显示「字节系 / 腾讯系 / 阿里云…」;属于某个应用公司的未知流量在统计里归到「XX系(未细分)」,云 / CDN / 运营商地址只标归属不归类。
- **流量形态识别**(`flow_shape.go`):按速率、包大小、上下行比例、持续时间判断此刻在 看视频 / 直播 / 视频通话 / 语音通话 / 玩游戏 / 下载 / 上传 / 浏览 / 后台;设备卡显示「此刻在:看视频」。
- **前台应用推断**(`fg_model.go`):综合流量形态、交互小包与多个应用的相对活跃度,推断「正在用:抖音 82%」并列出后台应用;设备卡「应用使用时长」里新增**前台时间线**(今天 / 3 天 / 7 天),区分「前台时长」与按流量算的「有流量时长」。API:`/api/devices[].fg`、`traffic_type`,`GET /api/fg_timeline`。
- **DNS 接管(实验,默认关闭)**(`dns_forwarder.go` / `dns_takeover.go` / `bin/dns_takeover.sh`):开启后热点设备发往网关 53 端口的查询由 HNC 代答(上游依次为自定义 / 热点网关 / 系统),查询那一刻就能认出应用,按域名封锁在解析层生效;每 10 秒健康检查,出问题自动放行直连(fail-open)。可选被封锁域名回「不存在」或 0.0.0.0、可选查询日志。设置入口在「应用识别」里,开启前会说明好处与风险。API:`dns_takeover_set`,`GET /api/dns`、`/api/dns/log`。

### Changed

- **设置页精简**:常用分组直接显示;全局带宽整形 / 飞轮排除名单 / 刷新与功耗 / 硬件加速兜底 / 模拟环境收进「高级」,自检 / 日志 / 运行状态 / 运行健康 / 维护收进「诊断」(折叠头显示自检结果摘要)。
- **设备卡精简**:延迟注入、低延迟 / 白名单、QoS 校准、设备识别、加密 DNS、7 天曲线收进「更多控制」(折叠头显示当前生效的项,如「延迟 50ms · 白名单」)。
- 折叠状态(设置分组、「高级」「诊断」、设备卡里的各小节)记在本机,刷新页面后保持。

### Fixed

- **点按钮后界面乱跳**:后台刷新与操作后的重绘改为就地更新(只改变化的节点),不再整块替换 —— 展开的折叠、滚动位置、正在输入的值不再被冲掉,进度条 / 柱子的入场动画不再每次刷新重放。
- **列表重排把卡片换走**:有卡片展开、手指在列表里或刚操作完的几秒内,设备列表顺序冻结;之后再用平滑移动(FLIP)排回自然顺序。此前封锁 / 改名后下一次轮询卡片就跳到别处。
- **开关来回闪 / 重复提交**:请求进行中的开关和分段控件保持「提交中」状态,不接受再次点击,后台刷新也不会把它改回旧值;失败只回滚一次。按钮在请求期间禁用并显示转圈。
- **弹层关闭时背后卡片跳一下**:弹层收起动画结束后再重绘背后的页面。
- **统计页「本机 / 热点流量」切换时段或保存设置时整页上下跳**:新数据回来前保留旧内容(变淡),回来后就地更新(审计里该处布局偏移从 0.8~1.5 降到 ≈0)。
- 分段控件每次重绘滑块都从最左边滑过来;展开折叠时多叠了一层整块缩放动画;保存应用限速后输入框闪回旧值。

### 需真机验证

- DNS 接管在 ColorOS 热点上的 DNAT 路径与 fail-open;前台推断的准确度(欢迎用「纠正识别」反馈);armv7 包。

---

## [5.22.0-rc1] - 2026-10-01

**预览版 · 三版改造之三「性能与维护」**:按活动状态自动降频与功耗自测 + WebUI 拆分模块 + 安全加固 + 32 位 ARM(armv7)安装包。

### Added

- **功耗:按活动状态自动降频**(`power_activity.go` / `power_sched.go` / `bin/hnc_activity.sh`):每 15 秒判断亮屏(背光节点优先,`dumpsys power` / `display` 兜底)、热点是否开启、在线设备数、是否有人在看界面,分为 热点未开 / 无设备 / 后台 / 活跃 四档,写 `run/activity.json`。各后台循环按档位放慢(例如热点未开时按应用流量 10→300 秒、设备合并检测 30→600 秒、dpid 连接表扫描 15→60 秒),**配额 / 分时段 / IPv6 新地址同步 / watchdog 的 60 秒节拍和硬件加速兜底的重申在任何档位都不变**;档位一变立即恢复。顺带修掉几处空转:热点关着时 dpid 守护脚本每 3 秒一轮(约每分钟 200 次 fork)、dpid 找不到热点口时每 2 秒重试并写文件、亮屏时 watchdog 仍反复跑 `cmd power`、未开本机流量归因仍每 5 秒采样。
- **功耗自测**(`GET /api/power`,自检「进程与资源 → 功耗」):每 5 分钟采样 httpd / hotspotd / dpid / 守护脚本的 CPU 时间与唤醒次数,给出 5 分钟 / 1 小时 / 自启动的 CPU 占用、每小时 CPU 秒、各档位耗电和各循环当前间隔;合计超过 180 CPU 秒/小时报警告。
- **WebUI 访问控制**(`webui_access`:全部 / 白名单 / 仅本机,`bin/webui_guard.sh`):在防火墙层直接断开不在名单里的设备,Go 层再挡一道;任何模式下都拒绝来自蜂窝接口的连接(此前 8443 在蜂窝 IPv6 公网地址上可达);会把自己锁在外面的设置返回 409 并说明原因;本机 / KSU WebUI 永远放行。
- **32 位 ARM(armeabi-v7a)安装包**:Release 同时提供 `HNC-<ver>-arm64.zip` 与 `HNC-<ver>-armv7.zip`;Go 与 C 全部二进制支持 armv7,安装时(`customize.sh` / `bin/hnc_arch.sh`)检查设备 ABI,刷错包会中止并提示该刷哪个。

### Changed

- **WebUI 拆分模块**:`index.html` 从 4558 行拆成页面骨架 + `css/base.css · apple.css · liquid.css` + `js/core · fx · devices · apps · stats · settings · sheets · main.js`(普通 `<script>`,KSU 的 file:// 与远程浏览器都能用),行为不变(三种风格 × 明暗 × 各页面的计算样式与拆分前逐项比对一致);首帧脚本提前设置主题与风格,避免闪烁;httpd 为 css / js 提供 `no-cache` + `Last-Modified`。删掉若干未使用的函数与样式,清理注释里无意义的版本前缀。
- **安全加固**:配对 PIN 防暴力破解(每 IP 10 分钟 5 次,锁定 10 分钟起翻倍、封顶 4 小时;同一配对码累计错 10 次作废;失败写审计并告警 `auth_bruteforce`);配对文件过期时间上限 600 秒;内联脚本 CSP 由 `'unsafe-inline'` 改为 sha256 白名单,补 Referrer-Policy / COOP / `form-action`,`/api/*` 默认不缓存;`pair_new` 返回的明文 PIN 不再写入审计日志。
- Magisk 安装脚本换成官方模块安装模板(旧版在 Magisk 下无法安装,KernelSU / SukiSU 不受影响)。

### Fixed

- 32 位 ARM 上 bpf 系统调用号写死为 280(实为 `waitid`),Go 与 C 都改为按架构选择。
- `/api/whoami` 类型断言错误,始终返回 401。
- json-health 页面按钮经 httpd 访问时被 CSP 拦截;更新日志里失效的「查看历史版本」按钮(历史版本默认全部展开)。

### 需真机验证

- 熄屏 30 分钟前后 `/api/power` 的 CPU 秒/小时;ColorOS 背光节点能否判断亮屏(`screen_source` 应为 backlight)。
- 远程浏览器打开 WebUI 无 CSP 报错(KSU 内 WebUI 不经过 httpd,不受影响)。
- WebUI 访问白名单切换后,名单外设备确实连不上、本机始终可用。
- armv7 包在 32 位 Magisk 设备上的安装与运行(作者没有 32 位设备)。

---

## [5.21.0-rc1] - 2026-10-01

**预览版 · 三版改造之二「准确性」**:按 v5.20 真机自检报告修复 + MAC 随机化合并 + 加密 DNS 策略 + VPN/代理识别与共现推断 + 系统统计校准 / 硬件分流漏计 / 统计健康。

### Fixed(来自真机自检报告)

- **能力探测文件损坏**:`capability_probe.sh` 统计 SELinux 拒绝次数时 `grep -c … || echo 0` 在没有记录时输出两个 `0`,整个 `capabilities.json` 解析失败(自检「能力探测结果」[FAIL] 的根因,老问题)。计数字段加整数兜底;先写基础能力、队列探测改为限时后台(默认 45 秒,超时本次开机不再尝试加载模块并清理残留探测口)。
- **开 VPN 时热点上游判断成 tun0**:`hnc_iface.sh` 在子 shell 里给变量赋值,系统热点服务报告的上游永远取不到。修复后优先用系统热点上游;`iface_detect.json` 新增 `tether_upstream / local_upstream / vpn_active`,本月流量按热点真实上游拆分本机与热点,自检显示「热点上游 rmnet_data3(蜂窝) · 本机走 VPN tun0」。
- **SukiSU 被识别为 KernelSU**:按证据强弱识别(版本串 / 管理器数据目录 / kpm 子命令 / SuSFS),证据不足时显示「KernelSU 系(可能为 SukiSU)」。
- 自检补项:IPv6 邻居事件订阅、时钟守护、低延迟队列尝试过程、高通 IPA 可能绕过热点计数的提示;IP→域名映射为空时区分「还没有流量」与「路径异常」。

### Added

- **MAC 随机化合并**:按 DHCP 主机名 / DHCP 指纹 / 设备识别 / TLS(JA4)指纹 / 常用应用 / 上下线时间给「疑似同一设备」打分(0–100,附理由,同时在线过的排除),设备卡提示「可能是某某换了 MAC」,告警 `mac_merge_suggest`。一键合并迁移全部按设备存储(限速 / 延迟 / 白名单 / 黑名单 / 名称 / 识别纠正 / 按应用限速 / 时长上限 / 类别封锁 / 网站封锁 / 配额 / 时段 / 已用量 / 认识的设备),真实规则重新下发;任一步失败完整回滚;冲突时 409,可选「以旧设备设置为准」强制合并。历史用量通过 `data/mac_aliases.json` 别名继续累计。`GET /api/mac_merge`,动作 `device_merge / device_merge_dismiss`。
- **加密 DNS 策略**(设置 → 应用识别,设备详情可单独覆盖):关闭 / 拦截 DoT(拒绝 853,「私人 DNS=自动」回落明文)/ 严格(再拦常见公共 DoH 解析器的 IP 与 SNI / DNS 名)。各类拦截计数;dpid 被动观测加密 DNS 迹象。代价:私人 DNS 设为「指定主机名」的设备在 DoT / 严格下无法解析。`GET /api/encdns`,动作 `encdns_set`,脚本 `bin/encdns_sync.sh`,名单 `data/encdns_resolvers.txt`。
- **VPN / 代理识别**:按最近 5 分钟的流量特征(WireGuard / OpenVPN / IPsec / L2TP / WARP 端口、VPN 服务域名、单一可疑对端占比)判定「确定 / 可能」,设备卡标出;这部分流量归到「VPN/代理隧道」,不再算未识别,也不计入应用时长。
- **共现推断**:没有域名的新连接,若前后 5 秒内该设备只有一个真应用在建连,推测为该应用并标「推测」(广告 / SDK / 系统不作依据);有规则或域名后以规则为准。
- **系统统计校准**:每 15 分钟读取 Android 自带的 netstats,和本月流量对账(差 ≥ 5% 且 ≥ 32 MB 标偏差);可选「以系统为准」,与系统「流量管理」一致。热点口 / 防火墙 / 系统热点统计三方对比,估算高通 IPA 或 BPF 分流造成的漏计(如「硬件分流导致漏计 ≈ 40%」)。
- **统计健康**(设置 → 运行健康,`GET /api/stats_health`):精确模式、统计是否停滞、时钟、兜底、分流漏计、与系统统计的偏差。

### Changed

- 没有域名的新连接晚一轮(10 秒)记账,以便做共现推断。

### 需真机验证

- ColorOS 16 上 `dumpsys netstats` 的实际格式、`--poll` 是否放行;IPA 分流时系统热点统计是否包含 IPA 字节。
- 严格模式的规则下发耗时;Wi-Fi 通话(IPsec)是否被误判为 VPN。
- 合并流程中的规则重下发(`apply_app_limits.sh` / `connblock_sync.sh` / `json_set.sh device_remove`)。
- `/data/data/com.sukisu.ultra` 是否存在(存在即可确认 SukiSU)。

---

## [5.20.0-rc1] - 2026-09-30

**预览版 · 三版改造之一「可观测与兼容」**:自检报告 + 多机型兼容层 + IPv6 上行空窗 + 时钟健壮性 + 低延迟队列兜底链 / 限速精度 / 按应用限速避开共享 CDN。

### Added

- **自检报告**(设置 → 诊断 → 自检报告,`selfcheck.go` / `selfcheck_api.go`):9 个分区并发、总时长 ≤ 18 秒 —— 设备与系统(ROM / SoC / 内核 / root 方案 / SELinux / WebUI 入口)、限速能力(tc 各 qdisc/filter/action、上行模式、低延迟队列实测)、防火墙(ip(6)tables 各 match、conntrack 计数与事件)、硬件加速(兜底状态、AOSP tether BPF、高通 IPA / 联发科 HWNAT / 三星 / 展锐)、热点与网络(接口与识别方式、上游、共享状态、双卡、热点 IPv6、开热点命令)、IPv6 覆盖(逐台比对 IPv6 地址与已装过滤器)、时间、进程与资源、识别(dpid、未识别占比、私人 DNS)。每项 [OK] / ! / [FAIL] / · 并附修复建议;全程只读(测试断言不发出任何 add/del 命令)。导出文本 + JSON 到 `exports/`,默认给 MAC / IP 打码。`GET /api/selfcheck`,动作 `selfcheck_run` / `selfcheck_export`。
- **多机型兼容层**:
  - 统一热点接口探测 `bin/hnc_iface.sh`(用户设置 → `dumpsys tethering` → 共享防火墙规则 → `dumpsys wifi` 热点接口 → 按名扫描),结果写 `run/iface_detect.json`;识别 USB / 蓝牙 / 以太网共享(只上报,不管控)。设置 → 热点显示识别方式。
  - 蜂窝 / 热点接口名规则表 shell 与 Go 共用一份(高通 / 联发科 / 三星 / 展锐 / Tensor),有测试防止两边漂移。
  - 定时开关热点:先探测再按可用命令链依次尝试,记录成功方式(`run/softap_method.json`)。
  - root 方案识别(SukiSU / KernelSU / KSU-Next / APatch / Magisk)与对应 busybox;Magisk 写 `run/webui_url`(浏览器访问 `http://127.0.0.1:8444`)。
  - 联发科 HWNAT 检测,兜底选「始终」时尽力关闭(实验性,高通一律跳过)。
  - 老内核:可选功能静默降级;修连接事件订阅失败每 60 秒刷一条日志。
- **IPv6 新地址事件驱动**(`neigh_v6.go`):httpd 订阅内核邻居事件,设备出现新的 IPv6 地址约 1 秒内同步该设备的过滤器(500 ms 合并);`v6_sync.sh` 增量补装(不清空重建,无空窗)、消失地址保留 5 分钟后清理、每台最多 16 个地址、加互斥锁。每 60 秒全量对账保留为兜底。
- **低延迟队列兜底链**(`bin/qdisc_caps.sh`):开机尝试加载 cake / fq_codel / fq,按 cake → fq_codel → fq → sfq → pfifo 选可用的最好一档并记录尝试过程(`run/qdisc_caps.json`,`/api/capabilities.qdisc_caps`);设备低延迟模式显示实际队列。设备默认叶子 AQM(`tc_leaf_aqm` auto / on / off,设置 → 全局带宽整形):auto 只在 cake 或 fq_codel 可用时启用,配了延迟 / 抖动 / 丢包的设备仍用 netem。

### Changed

- **限速精度**(`bin/tc_rate_calc.sh`,tc_manager 与按应用限速共用):< 1 Mbps 的 burst 按速率缩小(最小 2×MTU);100–999 Mbps 取约 20 ms 数据量;显式 quantum(1514..60000,tc 不认时自动退回)。
- **按应用限速跳过共享 CDN IP**:反查表同时归属其他应用、或规则库标成 CDN / 云的地址不打标记,避免误伤;`/api/app_limits` 带 `ips_total / ips_shared_skipped / ips_limited`,界面提示「跳过 N 个共享地址」、全部共享时提示「限速暂未生效」;可在设置里改回包含共享 IP。
- **时钟健壮性**(`clock_guard.go` / `bin/hnc_clock.sh`):时间未同步(年份 < 2025 或早于已记录的最晚时间)时,按应用流量 / 本月流量 / 配额与时段 / 应用时长 / shell 统计与清理全部暂停写入;时钟跳变 > 10 分钟时重建计数基线。

### Fixed

- 时钟跑到未来时「清理长期未见设备」可能把全部规则当成过期删除。
- 已开低延迟的设备再次设置限速时叶子被重置回 netem。
- `rate_to_mbps_num` 不认 `Gbit`,复用 1 Gbit class 时 burst 被算成 16k。

### 需真机验证

- 自检报告在本机的实际结果(请导出发回,尤其是限速能力、硬件加速、IPv6 覆盖三节)。
- `qdisc_caps.json` 里 cake / fq_codel 能否被加载;ColorOS 的 tc 是否接受 htb `quantum`。
- `run/v6_neigh.json` 的 `active` 是否为 true(SELinux 是否允许订阅邻居事件);隐私地址轮换后约 1 秒内 `tc filter show dev ifb0` 出现新地址。
- 开机时 `run/clock_state.json` 由 `sane:false` 变 `true`,且不出现 1970 / 2000 日期文件。

---

## [5.19.0-rc2] - 2026-09-30

**预览版**:模拟环境 + 本机/热点月流量(分卡) + 设备流量配额与分时段限速 + 应用使用时长 / 时长上限 / 按类别封锁 / 未识别流量。

### Added

- **模拟环境(调试)**(设置 → 模拟环境,`sim.go` / `sim_merge.go`):开关、预设(家庭 6 台 / 繁忙 8 台 / 空闲 4 台)、手动添加模拟设备(名称、类型、速率、在用应用)、列表与清空,最多 32 台。模拟设备 MAC 固定为本地管理段 `02:5e:00:xx:xx:xx`,速率按时间 + 种子平滑生成,今日流量在内存积分。合并进设备列表、实时速率、SSE、连接明细、按应用流量、统计、月用量、在线时长、DPI 历史、应用时长、未识别流量、本月流量,均带 `sim:true`,界面标「模拟」,设备页顶部有「模拟环境已开启」横幅。**安全**:对模拟 MAC 的设备级动作在 `dispatchAction` 最前面拦截,只改模拟状态;配额 / 时段 / 时长上限 / 类别封锁对模拟设备只写配置、只算视图,执行层一律跳过 —— 测试逐个验证 23 种动作不调用任何脚本、不写真实状态文件。关闭时输出与未开启逐字节一致。`GET /api/sim`,动作 `sim_set / sim_device_add / sim_device_update / sim_device_del / sim_clear / sim_preset`。
- **本月流量 · 本机与热点**(分析 → 流量统计,`phone_usage.go`):每 60 秒读 `/proc/net/dev`,按接口归类蜂窝 / Wi-Fi / 热点(排除 clat `v4-rmnet*`、IPA 汇总口、`r_rmnet*` 以免重复),蜂窝流量归到采样时的默认数据卡(`multi_sim_data_call` / `dumpsys isub` → `siminfo` 对应卡槽与运营商)。本机 = 上游 − 热点(按方向截 0,近似)。计数器复位 / 接口重建 / 重启自动识别。可设结算日(1–28)、两张卡的套餐与提醒百分比,到 80% / 100% 各提醒一次(`phone_quota`)。按天存 `run/phone_usage.YYYYMMDD.json`,保留 400 天。`GET /api/phone_usage?period=cycle|month|today|7d|30d`,动作 `phone_usage_set`。
- **设备流量配额**(设备 → 流量配额,`limit_policy.go`):每日 / 每月上限,超额后限速(默认 ↓1 / ↑0.5 Mbps)或断网,下个周期自动恢复为手动设置;月周期与本月流量共用结算日。每台设备每周期提醒一次(`device_quota`)。
- **分时段限速 / 断网**(设备 → 分时段限速):按星期与时间段(支持跨零点,最多 16 段)。优先级:封锁 > 配额 > 分时段 > 手动。设备卡显示「当前生效:… · 来自分时段 / 配额」。控制器只在期望规则变化时下发,与手动操作串行,重启后自动重算。
- **应用使用时长**(设备 → 应用使用时长,`app_time.go`):10 秒内 ≥ 8 KB 记为在用,只统计真应用(广告 / SDK / 系统 / 未识别不计),单轮最多记 20 秒。`/api/app_usage` 带 `active_sec`,新接口 `GET /api/app_time`。
- **应用每日时长上限**:用完自动封锁该应用到次日 0 点(派生封锁项,不占手动封锁 200 条额度),提前 5 分钟提醒。动作 `app_time_limit_set / app_time_limit_del`。
- **按类别封锁**(设备 → 按类别封锁):一键封锁某台设备的整类应用(视频、游戏、社交、购物……)。动作 `category_block_set`。
- **未识别流量排行**(分析 → DPI 分析):按字节排序的未识别域名 / IP,方便补规则。`GET /api/dpi_unknown`。
- 接口文档 `docs/API.md` §18。

### Fixed

- 设备页顶部速率卡在设备数为两位数时,「在线 N / M 设备」在手机宽度下被截断。
- 设备卡展开区在任意输入框按回车都会触发「应用延迟」,现在只有延迟的三个输入框会。

### 需真机验证

- 双卡识别(`settings get global multi_sim_data_call`、`content query content://telephony/siminfo` 在 ColorOS 16 的输出)与蜂窝接口名。
- 骁龙 IPA 硬件分流是否让热点流量绕过内核计数器(对比 HNC 与系统「流量管理」)。
- 应用使用时长与 ColorOS 屏幕使用时间的偏差;游戏类封锁对直连 IP 的效果。
- 配额限流 1 / 0.5 Mbps 实际生效,跨零点时段按时切换。

---

## [5.19.0-rc1] - 2026-09-30

**预览版**:切页空白修复 + 液态玻璃风格 + 全新界面 HNC Glass 预览(示例数据)。

### Added

- **界面风格「液态玻璃」**(设置 → 外观 → 界面风格,叠在苹果风结构之上,`data-glass="liquid"`):白色底 + 极淡的彩色环境光;底栏、顶部圆按钮、弹层、提示条用 Hyalite 真折射(按元素尺寸生成折射贴图,带色散、菲涅尔暗边与高光);卡片为磨砂玻璃 + 四边高光;胶囊形按钮与蓝色染色玻璃主按钮;开关按住时滑块变成拉长的清玻璃;顶部是渐隐的滚动边缘模糊。低端机 / 非 Chromium 自动退回实色或普通磨砂。
- **全新界面预览 HNC Glass**(`webroot/glass.html`,设置 → 外观 → 预览全新界面):按 iOS 26 液态玻璃重新设计的交互原型 —— 往下滚会缩成小胶囊的玻璃底栏、设备磁贴网格、两档停靠可拖动的玻璃详情面板、液态限速滑块、玻璃水滴分段控件,以及现场调节玻璃通透度 / 折射 / 色散。**全部是示例数据,不连后端,不改任何设置**;左上角返回现在的界面。源码 `docs/prototype/hnc-glass.src.html`。httpd 新增 `/glass.html` 路由(与 changelog 同级的只读页)。

### Fixed

- **完整动画下切换标签有一段空白、底栏只显示一半**:苹果风切页用 View Transitions,切换前要给整个页面区拍快照,拍照期间渲染冻结;快照层又在最上层,滑动时盖住了底栏。标签切换改为原地轻快淡入(新页从 35% 不透明开始,旧页立即隐藏),不再依赖快照。

### Changed

- 默认风格动效收紧:切页 800→420ms、带方向的轻滑动;列表浮现 760→560ms、不再从全透明开始。

---

## [5.18.0] - 2026-09-30

**瘦身版:删除 nDPI 实验与旧统计迁移遗留,硬件加速兜底改为自动,dpid 识别补强,统计与封锁更准**。

### Added

- **硬件加速兜底**(`bin/hnc_offload_guard.sh`,设置 → 硬件加速兜底,`clsact_bpf_mode`: `auto` 默认 / `on` / `off`):
  - 分析结论:AOSP tether offload 旁路的是**下行**(直接转发到热点口出口,绕过 netfilter:IPv6 限速、iptables 统计、conntrack 字节、FORWARD 封锁全部失效);上行本来就被 HNC 的 pref 1 mirred→ifb 先截走。clsact 打标既拦不住转发,还和 mirred 抢 pref 1,单独开无效。
  - 真正有效的做法:检测到 offload 正在转发(`check_offload` = ACTIVE)时,经 hotspotd `OFFLOAD_DISABLE_GLOBAL` 把 limit_map 额度写 0 让 AOSP 退回常规路径,每 60 秒重申(system_server 会改写);热点关闭或 tether map 消失连续 3 轮才撤销,撤销后按 rules.json 重新通知受限设备。clsact 打标降为"始终"模式下的附带项(pref 1 未被占用时尽力安装)。
  - 状态写 `run/offload_guard.json`;`/api/config` 与 `/api/offload_status` 返回 `offload_guard`;新 action `clsact_mode_set`,旧 `clsact_bpf_enabled_set` 保留为别名(true→on / false→off)。兜底生效时不再弹"硬件 offload 可能绕过限速"横幅。
- **网站封锁 DNS 层**(`bin/connblock_sync.sh` 新链 `HNC_CONNBLK_DNS`):按设备丢弃对被封域名(含子域名)的 DNS 查询(`xt_string` 匹配 DNS 报文里的域名编码,大小写不敏感),网站换新 IP 时第一次连接也能拦住;IP 层保留。对有域名封锁的设备拒绝 DoT(tcp/853)使其退回明文 DNS。内核无 `xt_string` 时静默只做 IP 层;能力写 `run/connblock_caps.json`,设置 → 热点里显示「DNS 层: 可用/不支持」。
- **按应用流量精确统计**(`ct_events.go`):订阅 conntrack DESTROY 事件(纯 Go netlink),连接结束时补上最后一次采样后的字节,采样间隙里开始又结束的短连接也计入;订阅失败自动退回 10 秒轮询。`/api/app_usage` 新增 `precise`。

### Changed

- **dpid 识别补强**:
  - TLS ClientHello 跨 TCP 段重组(Chrome 的大 ClientHello 约一半 SNI 落在第二段;首段抓取长度 1024→4096,有界重组表 256 条 / 16KB / 3 秒),首段截断时宽松解析 SNI;标记 ECH,已知 ECH 外层名不写入反查表。
  - 新增明文 HTTP Host(80 端口请求首包),`src=http`。
  - DNS:CNAME 链逐跳跟随(映射到原查询名,链尾写 `cname`)、按每条记录 TTL 计算有效期(下限 10 分钟、上限 24 小时)、HTTPS/SVCB 地址提示、截断应答部分解析、DNS over TCP 长度前缀校验。
  - 活跃连接的远端 IP 自动续期,长连接不会因 DNS TTL 到期丢名字;IPv6 地址统一规范化。
  - `dpi_ipname.json` 新增 `cname` / `exp`,写盘间隔 5→10 秒且无变化不写;畸形包模糊测试不崩溃。
- 设置 → 日志:修复除「合并」以外的 13 个日志文件都打不开(前端请求名缺 `.log` 后缀,被白名单拒绝)。

### Removed

- **nDPI 实验**:`bin/hnc_ndpi_probe`(无源码预编译)、`bin/ndpi_*.sh`、`data/dpi_ndpi_config.json`、`webroot/ndpi-lab.html`、httpd 的 `ip_to_host.json` 兜底与路由、dpid 的 nDPI 兜底分类与 hnc_watchdog 拉起逻辑、`dpi_state.json` 的 `ndpi_available/ndpi_entries`。升级时 `service.sh` 的 `migrate_remove_ndpi` 自动停掉仍在运行的持续模式并清理残留文件(可重复执行)。
- **v5.2 统计迁移遗留**:`bin/stats_shadow_*`、`bin/stats_v52_*`、`stats_compare.sh`、`stats_migration_readiness.sh`、`stats_source_diag.sh` 及对应测试;`stats_sample.sh` 的 shadow 分支;`/api/config` 的 `stats_shadow_enabled`;前端「统计来源」残留代码。
- `webroot/classic.html`(经典界面)及其入口、`docs/webui-v2/`、过时的补丁说明与评审文档、误提交的 `src/dpid/dpid` 与 `src/dpid/hnc_watchdog` 本地编译产物。
- 设置里无效的「远程访问鉴权」开关(远程访问一律要求配对,该开关早已不起作用)。

### Fixed

- `hnc_clsact_ctl uninstall` 删除 filter 时不带 kind,会连带删掉 HNC 自己的上行 mirred,导致上行限速静默失效 —— 现在只删 `bpf` 类型。
- `bin/hnc_clsact_sync.sh`、`bin/debug_bundle.sh` 缺可执行权限(ci_preflight 报错)。
- 健康汇总把只有 `"ok":true` 的诊断输出判为 unknown,健康页一直显示 warn。

### 需真机验证

- ColorOS 上 hotspotd 写 limit_map 是否被 SELinux / system_server 很快覆盖(看 `logs/offload_guard.log` 与 `slowpath` 字段)。
- httpd 能否收到 conntrack DESTROY 事件(看 `/api/app_usage` 的 `precise`)。
- 内核是否有 `xt_string`(看设置里「DNS 层」)。
- dpid 的 TLS 末段放行(dpid 日志 stats 行 `tls_pending` 涨而 `tls_reasm` 不涨说明没抓到,不影响其它功能)。

---

## [5.17.0] - 2026-09-30

**苹果风主题(测试版)+ 可逐项开关的动画效果**。默认风格不变,在「设置 → 外观 → 主题与动画」里切到「苹果风」。

### Added

- **界面风格切换**(`hnc6.style`):默认 / 苹果风。苹果风是一层 `html[data-style="apple"]` 覆盖样式,不改页面结构,切回默认即完全还原。
  - 视觉:iOS 系统色(浅色 #F2F2F7 分组底 / 深色纯黑底 + #1C1C1E 卡片)、16px 页边距、分组圆角列表(44pt 行高、17/13 字号、从文字处开始的缩进分隔线、29pt 圆角图标)、51×31 开关、iOS 分段控件、50px 按钮;设备卡展开区改为内嵌浅灰分组。
  - 导航:34pt 大标题随滚动收起成顶栏居中小标题,顶栏滚动后渐显毛玻璃。
- **动画效果**(设置 → 外观 → 主题与动画 → 动画效果),预设「关闭 / 克制 / 标准 / 灵动」,也可逐项开关(`hnc6.fx`):
  - 大标题收起、页面切换(View Transitions:新页从右推入、旧页后退变暗;不支持的 WebView 自动退回原切页)
  - 弹层背景缩放(弹层弹出时背后页面缩到 0.94 并变暗,跟手下拉;下拉超过 90px 或快速下甩即关闭,否则弹簧弹回)
  - 共享元素展开(弹层从刚点的那一行 / 卡片里长出来)
  - 按压回弹、列表错开浮现、数字滚动、触感反馈
  - 弹簧手感:轻快(stiffness 300 / damping 30)/ 有弹性(200 / 20)。弹簧可被打断:拖动中松手、动画中再次拖动都从当前位置和速度继续。
  - 「试一下」按钮:弹层 / 切页 / 列表浮现 / 数字滚动,当场预览当前设置。
- **性能模式**:启动时测 40 帧,低端机或连续掉帧时自动简化(去掉毛玻璃、背景缩放、共享元素展开,列表只浮现前 4 行);可手动「简化 / 恢复完整」,手动选择后不再自动切换(`hnc6.lowfx`)。系统「减少动态效果」仍然优先。

### Fixed

- 苹果风下组标题样式 `.sec` 误命中带 `sec` 类的次要按钮(「清除」「关闭」),按钮变成灰字小号 —— 改为 `.sec:not(.btn)`。

---

## [5.16.1] - 2026-09-30

**推 main 自动发正式版**。

### Changed

- CI(`.github/workflows/build.yml`):push 到 main 时,若 `module.prop` 的版本号对应的 tag 还不存在,构建完成后自动创建 tag + 正式 GitHub Release 并挂上模块 zip、sha256 与 DPI 规则包;tag 已存在(版本号没升)则只构建不发版,不会重复发。Release 说明直接取 CHANGELOG.md 里对应版本的那一节。
- 原因:Actions 里的构建产物(Artifacts)必须登录 GitHub 才能下载,而且是 zip 套 zip,手机上经常下不下来;Release 附件是公开直链,手机浏览器可直接下载。

---

## [5.16.0] - 2026-09-24

**全量真实统计 + 补齐排查出来的缺口与半成品**(依据一次前后端逐项对账:路由 / 动作 / 配置字段 / dpid 输出 / 脚本调用)。

### Changed

- **统计页只保留全量统计**(iptables 计数器),去掉「统计来源」选择与 Shadow 选项。原默认的「应用归因(DPI)」口径只含 dpid 抓到的握手包(cBPF 只放行 DNS 与 TLS/QUIC 握手),按应用字节数严重偏小。
- 分析页「流量历史」优先使用新的按应用真实流量,无累计数据时才回落 DPI 历史。

### Added

- **按应用的真实流量统计**(httpd `app_usage.go`):后台每 10 秒读连接表,按连接做字节差分,按 (设备, 应用, 小时) 累加;应用归属同实时连接(规则命中 IP → DNS/SNI 反查),其余记「未识别」/「局域网」。首轮只建基线不计历史字节,计数器回绕按 0 处理;`run/app_usage.YYYYMMDD.json` 每分钟落盘、保留 32 天。新接口 `GET /api/app_usage?days=&mac=`。统计页新增「按应用 · 真实流量」。
- **通话检测**:dpid 规则里的「微信电话」子类依赖包速率,但抓包过滤器根本不放行媒体流,从未触发。改在 httpd 用连接表判断 —— 非 443/53/123 等的 UDP 连接双向持续收发、上下行量级接近、持续 ≥8 秒即为通话,>600 kbps 记为视频通话,能对上应用的显示「微信 · 语音通话」。设备项新增 `live_call`,`live_apps` 带 `category`;设备卡显示通话标记与「此刻：视频 72% · 社交 20%」。
- **按设备封锁域名 / IP**:实时连接里点一条连接 → 封锁该域名(含子域名)/ 只封这个 IP / 给该应用限速 / 复制。`data/conn_blocks.json` 由 httpd 按 DNS/SNI 反查表展开成 `run/conn_blocks.flat`,新脚本 `bin/connblock_sync.sh` 在独立链 `HNC_CONNBLK`(filter/FORWARD 第 1 位)按 `-m mac --mac-source <mac> -d <ip> -j REJECT` 落地(v4+v6,只接受 IP 字面量与合法 MAC);反查表变化时后台重新展开同步;watchdog 三处随白名单重同步,cleanup 清理。动作 `conn_block_add` / `conn_block_del`,`/api/connections` 返回 `blocks` 与每条的 `blocked`。
- **设备识别手动纠正**:`data/device_ident_override.json`,动作 `device_ident_set`(类型 / 系统 / 版本 / 品牌 / 型号,`clear=true` 恢复自动),合并时覆盖自动结果、把握 100%。
- **新设备接入提醒设置 + 告警总开关**(后端 `alert_config_set` 的 `unknown_device` / `master` section 早已存在,界面此前没有):开关、免打扰时段、最短提醒间隔。
- **「新发现的应用」管理页**:已忽略的可撤销(`discover_unignore`),已加入规则库的可删除(`user_rule_del`,dpid 按 mtime 自动重载);`/api/discover` 返回 `ignored` 与 `user_rules`。
- **本机连接明细**:应用页「此刻连接明细」,`/api/self/attrib?latest=1` 返回最近一次采样并补上远端域名。
- 分析页总体状态补充 nDPI 辅助、证据账本、指纹种数。

### Internals

- 新测试:app_usage(基线 / 增量 / 新连接 / 局域网 / 计数器回绕 / 落盘)、通话检测(正反例与持续时间)、封锁展开与跟随反查表、识别纠正、发现管理;`test_connblock.sh`(规则生成、注入行过滤)。
- 需要 CI 重编 `hnc_httpd`(本版 dpid 未改)。

---

## [5.15.0] - 2026-09-24

**未知应用自动发现**:规则库认不出的流量,自动聚类并查出是哪个 App,确认后一键进规则库。

### Added

- **陌生域名聚类**(dpid `output/discover.go`):规则不命中的 DNS/SNI 名字取可注册域为节点;同一设备前后 5 秒内出现的不同节点两两连边(+1,同 JA4 再 +1),边权 24 小时半衰;有效权重 ≥3 的边并查集合并,强边度数 >24 的枢纽节点(多半是共用 SDK/CDN)不参与合并。节点 2000 / 边 20000 上限(LRU),7 天未见的节点清除。输出 `run/dpi_discover.json`(30 秒,无变化不写,重启读回)。
- **JA4 → 公司家族学习**(`output/ja4family.go`):已知应用(仅 TierApp)的 JA4 按规则所属公司计数,样本 ≥20 且单一公司占比 ≥70% 才认定家族(浏览器等混用 JA4 自然不标);陌生组按组内 JA4 投票得到"疑似 XX 系"。学习表 `run/dpi_ja4family.json`。
- **本机安装包域名扫描**(新包 `src/dpid/apkscan`):流式扫描 `/data/app` 下各 App 的 classes*.dex、resources.arsc(另按 UTF-16 扫)、assets 文本,提取可注册域;过滤基础设施/标准类域名,出现在 ≥6 个 App 的记为共用 SDK 不归属;按 APK 大小+mtime 增量缓存,超 400MB 跳过,损坏包不影响整轮。输出 `run/apk_domains.json`(含 `suffix_index` 反查)。dpid 启动 10 分钟后首轮、之后每天一轮,`run/apk_scan.request` 触发立即扫描;`hnc_dpid -apk-scan` 一次性扫描。
- **服务器证书主动探测**(httpd `api_discover.go`):对陌生组的主机名连一次 443 读证书组织名与 SAN(只读不发数据;优先用 dpid 反查到的 IP,规避 Android 上 Go 没有 resolv.conf),组织名映射到中文公司名,SAN 里的兄弟域名一并用于匹配本机 App。后台每 20 秒最多一组,失败 6 小时后重试,`rules.json` `discover_cert_probe` 可关。
- `GET /api/discover`:汇总各组 + 证书 + 本机 App 命中,按 本机 App > 证书公司 > JA4 家族 > 主域名 给出结论与把握度。
- 动作:`discover_confirm`(写入 `etc/dpi_rules.d/99-user-custom.json`,同 id 合并后缀,dpid 按 mtime 自动重载)、`discover_ignore`、`discover_probe`、`apk_scan`、`discover_cert_probe_set`。
- WebUI:分析页「新发现的应用」入口卡片 → 二级列表(每组的结论与线索标签)→ 三级详情(本机 App / 证书 / 指纹 / 域名 / 出现设备 + 名称、分类、域名勾选,确认或忽略);设置 → 应用识别 新增证书开关与入口。

### Internals

- 新测试:聚类(共现合并、跨设备/超窗口不合并、阈值与同 JA4 加权、衰减、落盘读回、容量与并发 -race)、家族学习(混用与 SDK 不标);apkscan(dex/arsc/assets 提取、误判过滤、SDK 频率过滤、增量缓存、损坏/超大/取消、跨块边界);httpd 发现流程(结论优先级、确认写规则与合并、非法输入、忽略)。
- 需要 CI 重编 `hnc_dpid`、`hnc_httpd`。

---

## [5.14.0] - 2026-09-24

**「正在使用的应用」准确度专项**。

### Added

- **QUIC Initial 解析**(dpid `capture/quic.go`):cBPF 额外放行 UDP 目的 443 的 long header 包(BuildFilter 67→74 / RawIP 68→75 条;QUIC 放行 snaplen ≥2048,否则 1200 字节的 Initial 被截断无法解密),按 RFC 9001 / 9369 由 DCID 派生 Initial 密钥(QUIC v1、v2、draft-29),去头部保护 + AES-128-GCM 解密,跨包且被打乱切碎的 CRYPTO 帧按 offset 重组(256 并发 / 16KB / 3s),复用现有 ClientHello 解析得到 SNI、ALPN 和 JA4(首字符 `q`);gQUIC Q046 明文 CHLO 取 SNI/UAID。产出与 TCP 相同的 TLS 事件,自动进入应用识别、IP→域名反查与设备识别。RFC 9001 附录 A 向量逐字节验证。
- **「正在用」**(httpd `live_apps`):按 conntrack 实时速率把每台设备的流量归到应用,指数平滑(τ=20s),取速率最高的几个;dpid 的每应用字节数只来自握手包,不适合判断"正在用"。
- **DNS 关联**:`dpi_ipname.json` 条目带规则归类(app / category),看不到 SNI 的连接按 DNS 解析结果归到应用;`/api/connections` 同样使用。
- **强制 QUIC 回落 TCP**:rules.json `quic_block`,`bin/quic_block_sync.sh` 在独立链 `HNC_QUIC`(filter/FORWARD 第 1 位)对热点口 UDP 443 回 REJECT(v4 + v6),新动作 `quic_block_set`;watchdog 在 iptables init / 接口迁移后随白名单一起重同步,cleanup 清理。

### Changed

- 应用分级(dpid `AppTier` / httpd `appTier`):广告、统计 SDK、CDN、云厂商、基础设施不算应用;系统服务只在没有真应用时显示。`ip_app_map.json` 带 category,SDK 命中 2 分钟内不覆盖真应用的 IP 归属(以前后写者胜,共用 IP 被 SDK 抢走,应用级限速跟着错)。
- `dpi_apps`(「最近」):过滤 SDK,真应用排在系统服务前,10 分钟内出现过的优先。
- WebUI:设备卡「在用」显示应用 + 实时速率,无实时数据时显示「最近」;设置新增「应用识别」分组。

### Internals

- 新测试:QUIC 密钥派生 / 报文解密 / 乱序重组 / 淘汰 / 篡改与截断不 panic / gQUIC;BPF 放行与丢弃;AppTier、SDK 不抢真应用、ipname 归类;httpd live_apps 平滑衰减与 DNS 关联(`v514_test.go`);`test_quic_block.sh`。
- 需要 CI 重编 `hnc_dpid`、`hnc_httpd`。

---

## [5.13.0] - 2026-09-24

**设备识别 / 实时连接 / 流量识别 专项增强**。

### Added

- **被动设备识别**(dpid, `src/dpid/output/devid.go`):抓包放行 DHCP(67/68)、DHCPv6(546/547)、mDNS(5353)、SSDP(1900)、NBNS(137)(cBPF +16 条指令,两种链路类型),解析主机名、DHCP opt60 厂商类 / opt55 参数列表指纹、mDNS `model=` / 服务类型、SSDP UA、NetBIOS 名;再叠加 DNS/SNI 域名信号(captive.apple.com、connectivitycheck、miui、heytap、hicloud…)与 JA4,按信号强度投票得出类型 / 系统 / 品牌 / 型号 / 置信度 + 证据。输出 `run/dpi_devid.json`(15s,有变化才写,重启读回;DHCP 只在接入瞬间出现所以必须持久化)。随机 MAC 设备也能识别。
- **IP→域名反查表**(`src/dpid/output/ipname.go`):DNS 应答(CNAME 链归到原始问的名字)+ TLS SNI(优先),LRU 4096,输出 `run/dpi_ipname.json`(5s)。
- **实时连接** `GET /api/connections?mac=`(httpd `api_conn.go`):读 `/proc/net/nf_conntrack`,按设备全部 IP(含 IPv6)过滤,富化域名(dpi_ipname → nDPI ip_to_host)、应用(ip_app_map)、常见端口服务名;两次采样差分出每条连接速率(首次访问时若 `nf_conntrack_acct=0` 尝试打开,对新连接生效);按应用/域名分组汇总;全表解析 1 秒内共享。不带 `mac` 返回每台设备连接数。
- `/api/devices`、`/api/live?devices=1` 设备项新增 `ident`;hotspotd 没拿到主机名时用 dpid 抓到的 DHCP/mDNS 名字(手动命名仍最高优先)。
- **未识别域名**:`dpi_state.json` 新增 `top_unknown`(全局 top20 + 每客户端 top5,已过滤 .local/.arpa/纯 IP/基础设施域名)。
- 新规则文件 `data/dpi_rules.d/45-cn-apps-extra.json`:22 个常见中国应用(携程、12306、虎牙、斗鱼、喜马拉雅、夸克、UC、得物、闲鱼、唯品会、哈啰、贝壳、58 同城、BOSS 直聘、懂车帝、汽车之家、美图、WPS、腾讯会议、网易邮箱、番茄小说、七猫);`dpi_rules.json` 已同步重新生成。
- WebUI:设备卡「实时连接」摘要 + 2 秒刷新的全部连接弹层(全部 / 活跃 / 按应用);「设备识别」区块(类型、系统、品牌型号、上报名称、服务、把握、证据);设备图标和副标题优先用识别结果;设备列表显示连接数;分析页新增「设备画像」,补库助手优先列未识别域名。

### Changed

- `classifyHost` 改为后缀索引:每次查找 40.6µs → 0.14µs 且零分配;与旧实现在约 9 千个派生主机名上逐条等价。
- `/api/live` 的设备签名加入主机名 / 低延迟 / 白名单 / 识别结果,这些变化也会触发设备卡重画。

### Internals

- 新测试:DHCP / DHCPv6 / mDNS / SSDP / NBNS 真实报文 + 截断 / 随机篡改不 panic;cBPF 解释器逐端口验证过滤器;devid / ipname / top_unknown / 规则加载;httpd conntrack 解析、速率差分、富化与 ident 合并(`v513_test.go`)。
- `src/dpid` 全部文件 gofmt。
- 需要 CI 重编 `hnc_dpid`、`hnc_httpd`。

---

## [5.12.0] - 2026-09-24

**补齐未完成的功能 + 限速核心路径 / DPI 守护进程专项修复 + 省电优化**。

### Added

- **定时开关热点 / 只在充电时开热点**：`rules.json` 里一直有 `hotspot_time_*` / `hotspot_charging_only` 字段但从没被读取，现在由新脚本 `bin/hotspot_schedule.sh` 落地(watchdog 每轮检查，开机自启先询问)。只在「应该开 / 应该关」发生切换时动作，时段外手动开的热点不会被反复关掉；支持跨午夜时段。设置 → 热点 → 定时与充电。
- **离线规则自动清理天数**可在界面修改(设置 → 维护，0 = 永不清理)。
- **设备卡显示本月已用流量**，开了月度配额时附占比并按预警/超额变色；新接口 `GET /api/usage_month`。
- 新动作 `hotspot_schedule_set`、`stale_ttl_set`；`/api/live?devices=1` 一次返回汇总与设备列表。

### Fixed

- **时区**：Android 上 Go 的 `time.Local` 恒为 UTC —— 免打扰时段错开 8 小时(白天静音、半夜推送)，今日统计 / 本月流量 / 在线时长 / 自然月的零点偏 8 小时。dpid、watchdog、httpd 统一改用真实系统时区。
- **月度配额每月 8 号后少算**：历史文件只保留 7 天，配额只统计到最近 7 天 —— 保留期提到 32 天。
- 限速核心路径：
  - 某些设备没有 mark_id 时会读到下一台设备的 mark_id，两台设备限速互相串。
  - mark_id=1 的设备(MAC 末字节 00/63/c6)撞上 HTB 父类，限速/延迟永远失败，清限速还会让全局整形失效。
  - 清一台设备的限速会误删下一台设备的过滤器，导致其上行不再限速。
  - 应用限速的清理范围误含默认类，每 30 秒删一次默认类，全局整形与默认队列失效。
  - IPv6 过滤器在热点重开 / 重启 / 换接口后不重建，走 IPv6 的设备绕过限速；残留过滤器会把旧设备的流量归到别人名下。
  - 清理离线设备规则时自己把自己锁死，陈旧的打标规则永远删不掉。
  - 热点换接口后最长 5 分钟规则打在已消失的旧接口上；ColorOS 关开热点重建同名接口后规则丢失且不恢复。
  - 关机时恰好持锁，开机后锁永远拿不到，恢复和限速全部失败。
  - 换接口后白名单的拦截规则还挂在旧接口上，新接口不再拦截。
  - 每次设上行限速都重装一遍镜像规则(检测字符串对不上)，期间上行不整形。
  - 每次开热点 watchdog 主循环白等 15 秒以上。
  - HTB 挂在多队列下时健康检查恒失败，每轮把设备规则整棵清空。
  - iptables 重建后恢复失败时黑名单设备会恢复上网。
- DPI 守护进程与 C 代码：
  - watchdog 日志满 1MB 时自死锁，之后规则恢复、告警全部静默停止。
  - 热点重开后抓包可能永久失明(重绑时旧句柄过早关闭)。
  - IPv6 / 双栈连接查不到所属 App，本机应用归因大面积落空；某接口抓包失败后永远不重启。
  - 告警已读 / 已知设备账本非原子写、多进程共用临时文件，可能写坏导致告警全部变回未读、所有设备重新报陌生。
  - 状态文件多写者互踩写出坏 JSON；指纹表无上限内存增长；多处外部命令无超时可能永久卡住；eBPF 采样传栈地址给内核。
  - launcher 关停时的信号竞态与无限等待；supervisor 直接 SIGKILL 导致误判崩溃循环。
- WebUI 交互(触摸自动化测试复现):
  - 在限速/延迟框里输入时, 只要有别的设备变化(如新设备连入), 列表重绘把输入清空、键盘收起。
  - 长按封锁: 按住后手指滑走照样会封锁; 按得稍久一点松手, 会点中就地出现的「解除封锁」→ 刚封锁就被解封。
  - **点底栏标签偶尔跳错页**(在设备点应用跳到分析、在设置点应用跳到设备): 松手时用透镜自身的弹簧速度算"甩"的惯性, 轻点时透镜正以 1000~2200px/s 冲向目标, 被当成甩多滑一格。现在轻点直接去手指下的标签; 拖动只在手指真的快甩(>700px/s)时加惯性, 最多多滑半格。
  - 底栏透镜切到最左/最右标签时回弹冲出底栏约 30px。
  - 柱状图柱子仅约 9px 宽很难点中, 改为点图表任意位置选最近的柱子。
  - 新增: 弹层可以下拉关闭。
- `ndpi-lab.html` 输出永远显示 0(回调签名错误)。
- 白名单同步在首次初始化时能拿到热点接口，不再退化成不限接口的拦截。

### Changed

- 省电与性能：本机界面每轮轮询合并为一次请求；远程浏览器改用实时推送，空闲时轮询放缓到 15~30 秒、切后台断开；远程访问的 cookie 校验结果缓存 5 分钟(不再每个请求一次 bcrypt)；授权设备列表只在有变化时写盘；`/api/iface_info` 不再每次拉起 shell 脚本。

### Internals

- 测试框架：独立风格的测试此前成败都不计数(失败也显示 ALL PASS)，现在按退出码记账；由此暴露的失败已修正，删除 8 个验证已于 v5.10.0 退役的 v5.2 统计灰度门禁的测试。新增定时热点、限速核心路径(16 条)、时区、配额保留期等回归测试。全量 ALL PASS 250/251。
- 需要 CI 重编：hnc_httpd、hnc_dpid、hnc_watchdog、hnc_dpid_supervisor、hnc_launcher。

---

## [5.11.0] - 2026-09-23

**新版 WebUI 正式上线 + 全量排查修复**。新界面替换原主界面(旧界面保留为「经典界面」),前后端功能逐项对齐；同时修了后端、JSON 写入层、白名单等一批问题。

### Added

- **新版 WebUI**(`webroot/index.html`)：沿用原版统计页的设计语言，二级内容一律就地展开；平板为「列表 + 右侧常驻详情」分栏；底部标签栏按住变液态玻璃透镜，可左右拖动、松手弹簧吸附，边缘有色散折射(Hyalite，VII-Cae，MIT)；页面切换、分段控件、开关等统一为弹簧动画，可在设置里关闭。
  - 同一份页面同时支持本机 KernelSU WebView(桥接 `127.0.0.1:8444`)与远程浏览器(同源 + 配对 cookie)；远程浏览器现在也拿到完整功能，不再是精简版。
  - 覆盖旧界面全部功能：设备限速/延迟/丢包/低延迟/白名单/应用限速/7 天曲线/重命名/长按封锁、批量、模板、全局操作、告警、本机应用归因与候选审核、数据导出、流量统计、DPI 分析与规则库、设置页全部分组。
  - 旧界面保留为 `classic.html`(设置 → 关于 → 经典界面)。
- 后端新增接口，取代旧前端直接在手机上跑 shell 改状态(绕过写锁与审计、远程不可用)：
  - 动作 `device_whitelist_set`、`qos_set`、`template_set`、`template_del`、`cache_clear`、`debug_bundle`、`dpi_rules_reset`、`dpi_rules_update`。
  - 只读 `GET /api/rules_export`(热点密码脱敏)、`/api/run_status`、`/api/proc_health`；`GET/POST /api/dpi_rules`(规则库导出 / 导入，≤512KB)。
  - `/api/config` 补 `hotspot_iface`、`tc_qos_mode`、`tc_qos_scale`、`qos_fallback`；`/api/devices` 补 `whitelist`，离线设备行补 `sqm_enabled` / `whitelist`。
  - `/api/exports` 同时列出诊断包(`.tar.gz`)，远程可下载。
- `docs/API.md`：hnc_httpd 完整接口参考。
- `bin/whitelist_sync.sh`：白名单模式落到 iptables 的唯一入口(httpd 开关 / 单设备白名单 / watchdog 重建 iptables 后都会调用)。

### Fixed

- **白名单模式从来不生效**：开关只改了 rules.json，没有任何地方调用 iptables 放行/拦截；另外链尾裸 `DROP` 挂在 FORWARD 上会连外网回来的应答包一起丢，白名单设备自己也会断网——现在先放行已建立连接，`DROP` 只拦热点接口进来的新连接。
- **设备「今日在线时长」永远是空的**：watchdog 采样时把变量当命令执行，写出非法 JSON；读侧也增加了坏行兜底，已落盘的历史能恢复。
- **统计页「今日 · 应用归因」恒为 0**、近 7/30 天首日只统计了一半；DPI 历史按 UTC 日期找文件，东八区凌晨数据读不到。
- 脚本超时后子进程占着输出管道不退，httpd 写锁永久卡死，之后所有操作都没反应。
- 远程页面的实时推送(SSE)一直 500，只能退回轮询。
- 配对 PIN 只按来源 IP 限流，换地址即可无限重试——增加全局上限。
- 证书与私钥替换中途崩溃会导致远程访问永久起不来——启动时校验配对，不匹配就重新生成。
- 速率参数超大数字可溢出绕过 10 Gbit 上限；数据导出可无限次、并发生成(现与写操作共用限流并串行化)。
- JSON 写入层：模板名含反斜杠会被改写且删不掉；纯数字的热点密码/SSID 被存成数字(开机自启读不到、前导 0 丢失)；并发写可能丢条目，收到 TERM 后会在无锁状态继续写；备份文件无限增长；`cfg_set` 在空对象上写出非法 JSON；`json_doctor` 恢复不是原子替换；`json_set_batch` 的临时参数文件可能错位或被符号链接截断。
- 旧界面遗留问题在新界面里全部修正：保存热点配置会把「开机自启」关掉；应用页所有提示不显示；模板里的延迟/抖动/丢包从不生效；设备卡的应用限速列表基本是空的；配对快捷链接不会预填 PIN；桥接模式把 HTTP 401/500 当成功静默吞掉；本地密钥首次读取失败后整页永远 401；启动失败重试成功后配置/能力/告警都停在默认值；告警面板「拉黑」绕过网关保护。
- 清理离线设备、白名单同步在 rules.json 为多行格式时匹配不到设备块(加固)。

### Removed

- 4 个只针对 v5.2-rc1.6~rc1.10 旧传输状态机、并写死版本号的过期测试(`test_webui_bridge_hint_rc1_10` 等)；其余旧界面测试改为检查 `classic.html`，并新增 `test_webui_v6.sh`(校验前端用到的每个动作和接口在后端都存在)。

---

## [5.10.6] - 2026-09-23

**WebUI 新版界面预览 v4**：修三处视觉 bug，底栏透镜加色散折射。不改动线上 WebUI。

### Fixed

- 选中的胶囊按钮顶部有一道白色高光线（看起来像留白）——选中态改用独立的投影。
- 主题切换的圆形扩散：旧画面被 View Transition 默认的淡出冲掉，扩散圈外一片空白、像卡住——关掉默认交叉淡化并加 1.2 秒兜底。
- 底栏透镜按下时从蓝色瞬间变白——蓝色改为独立一层，0.4 秒淡出过渡。

### Added

- 底栏透镜边缘的色散折射：Chromium / Android WebView 上由 Hyalite（VII-Cae，MIT）做真折射 + 三通道色散，另叠 CSS 红青色散描边；透镜下方原图标用遮罩挖掉，避免重影。

---

## [5.10.5] - 2026-09-23

**WebUI 新版界面预览 v3**：回到原版的视觉语言，补齐缺失的功能，底部标签栏改成可拖动的液态玻璃透镜。不改动线上 WebUI，刷机包内容不变。

### Changed

- `docs/webui-v2/index.html` 重做:
  - 全局沿用原版统计页的卡片、计数格、渐变柱状图和分段控件样式；二级内容全部改为就地展开的卡片，不再跳页。平板上设备页为 列表 + 右侧常驻详情。
  - 补齐原版功能：设备过滤、全局操作、批量/模板、延迟抖动丢包、白名单；应用页追踪概览/接口切换/未匹配 SNI/导出/追踪开关；分析页流量统计 + DPI 分析；设置页原版全部分组。
  - 底部标签栏：按住变成液态玻璃透镜（放大下方图标），可左右拖动，松手按弹簧物理吸附到最近的标签并切页，带惯性、挤压拉伸和边缘橡皮筋。
  - 动画统一为物理弹簧曲线（采样成 CSS `linear()`），页面切换方向感知，各控件加入回弹/果冻效果；支持关闭动画。

---

## [5.10.4] - 2026-09-23

**WebUI 新版界面预览改为 iOS 分栏风格**。不改动线上 WebUI，刷机包内容不变。

### Changed

- 设计预览由 `docs/webui-glass/`(液态玻璃)换成 `docs/webui-v2/`:浅色 / 深色 iOS 风格，平板左右分栏(列表 + 详情)，手机推入式详情页 + 边缘右滑返回；顶部导航栏大标题随滚动收起并变为毛玻璃模糊；列表浮现、弹簧指示块、按压缩放、图表生长等动画。

### Removed

- `docs/webui-glass/` 及其引入的 Hyalite 引擎(不再使用)。

---

## [5.10.3] - 2026-09-23

**WebUI 液态玻璃设计预览**。新增独立的设计预览页，不改动线上 WebUI，刷机包内容不变（`docs/` 被 CI 打包排除）。

### Internals

- 新增 `docs/webui-glass/`:苹果 Liquid Glass 风格的新版 WebUI 视觉方案。页面自包含，内置示例数据，不接后端；去掉了 DPI 识别、offload 检测、能力检测等检测类功能，背景为抽象柔光渐变(不含任何插画场景), 保留设备 / 应用 / 统计 / 设置四页，其中设备卡的限速、延迟、长按封锁、重命名，模板，筛选，统计图的悬停提示和表格视图都能操作。
- 折射效果采用 [Hyalite](https://github.com/VII-Cae/hyalite--liquid-glass) v0.5.0(作者 VII-Cae(VII),MIT):`hyalite.js` 原样引入,附 `LICENSE-hyalite`,页面「设置」页底部与 README 均署名。

---

## [5.10.2] - 2026-09-23

**开发环境:Claude Code 云端会话自动装好构建工具链**。不影响模块功能与刷机包内容(`.claude/` 被 CI 打包排除)。

### Internals

- 新增 `.claude/hooks/session-start.sh` + `.claude/settings.json`(SessionStart hook,仅在 `CLAUDE_CODE_REMOTE=true` 的云端容器执行):初始化 `third_party/libbpf` 子模块、预取 Go 1.25 工具链与模块、安装 Android NDK r27c 和 Android SDK(build-tools 34.0.0 + platforms android-34),并导出 `ANDROID_HOME` / `ANDROID_NDK` / `ANDROID_NDK_HOME`。与 `.github/workflows/build.yml` 的工具链版本对齐,会话内即可完整复现 CI 的 Go/C/eBPF 交叉编译与 applabel dex 构建。幂等:已安装部分直接跳过。

---

## [5.10.1] - 2026-08-29

**v5.10.0 终审修复批**。两路并行终审发现 6 个 Critical + 2 个 Important,全部修复——其中最严重的是 post-fs-data.sh 在 v5.9.92 的编辑事故(文件头被整段复制)。

### Fixed(Critical)

- **post-fs-data.sh 编辑事故**(v5.9.92 引入):LSM 部署块删除时把文件头约 96 行整体复制了一份(umask/规则初始化/资源拷贝全部跑两遍)、留下裸 `system/bin/sh` 残行,而真正的 LSM 部署块反而没删成。本版从 git 基线恢复文件后在干净副本上重做删除(已验证:umask 仅 1 处、裸行 0 处、LSM 引用 0 处、sh -n 通过)。
- **告警配置的两个开关是死按钮**(v5.10.0 引入):toggle 元素漏写 `data-action` 属性——点击只翻视觉状态,不发任何后端调用、不落盘;且两个保存按钮硬编码 `enabled:'true'`,UI 上不存在"关闭"路径。已补属性。
- **规则库在线更新 --install 必然失败**(三重断链,全部修复):①CI 产物是裸 `dpi_rules.json` 而脚本找 `dpi-rules.zip` 附件——CI 改为产出真正的 zip;②脚本的 `sed "s/.*://"` 贪婪匹配会剥掉 `https:` 的冒号,URL 变成 `//github.com/...` curl 拒绝——改为按 key 边界剥离并实测验证;③sha256 附件里是 JSON 的哈希而校验对象是 zip——改为对 zip 本身计算。另补上脚本头注释声称却从未实现的版本比对(相同版本跳过重装)。
- **「今日在线 X 小时」永不显示**:前端在脚本求值期(设备卡渲染之前)一次性拉取并填充,之后设备卡每次重渲都会抹掉已填文本且无重试。改为具名函数,renderDeviceList 每次渲染后调用。

### Fixed(Important/Minor)

- 「检查规则库更新」按钮在确认弹窗取消后永久禁用(confirmModal 无 onCancel 钩子)——检查阶段不再禁用,仅安装阶段禁用。
- 在线时长采样排除拉黑设备(被拉黑的不算"在线")。
- 统计来源切换的 toast 文案三态各自正确(之前 dpi 也显示"旧统计")。
- 若干注释纠错(灰度旗标退役说明等)。

### 已知待办(不变)

月度配额/anomaly 的配置 UI 本版已落地,但 clsact BPF 仍未真机验证;post-fs-data.sh 的恢复已通过 sh -n 与白名单完整性复核。

---

## [5.10.0] - 2026-08-29

**功能版本**。7 项优化与新功能一次推:告警配置界面、设备流量曲线、规则库在线更新、在线时长统计、统计链路收口、灰度旗标清理、轮询降频。

### Added

- **告警配置界面**(F1, 闭环 v5.9.93 遗留):设置页新增「告警」卡片——月度流量配额(开关 + GB/台/月 + 预警百分比)、异常流量检测(开关 + 倍数阈值 + 最低量 MB)。后端新增 `/api/alert_config` 读端点与 `alert_config_set` action(按 section 原子写 `data/alerts_config.json`,服务端补齐哨兵数值字段)。dpid 每 5 分钟 tick 重读配置,保存即生效。默认值复用 `alert.DefaultConfig()`,UI 与检测器语义不会漂移。
- **设备卡内嵌流量曲线**(F2):`/api/dpi_history` 新增 `mac` 参数(过滤出该设备的行);设备卡展开区新增「流量趋势」折叠块——7 天按小时分布柱状图(复用 DPI 页 SVG 渲染风格)+ 7 天合计 GB,懒加载(点按钮才请求)。
- **DPI 策展规则库在线更新**(F3):CI 新增打包步骤——每次发版自动把 `data/dpi_rules.d/`(32 文件/173 条)聚合为单文件 `dpi_rules.json`(带 `rules_version` 元数据)随 Release 上传。手机端新增 `bin/dpi_rules_update.sh`:`--check` 比对版本 / `--install` 下载 + sha256 校验 + 规则校验 + 安装为 `etc/dpi_rules.d/97-online-update.json`(加载序在策展集之后、99 用户文件之前——更新覆盖内置、用户自定义优先级最高)+ 自动重绑 DPI。前端「检查规则库更新」按钮。
- **设备在线时长**(F5):watchdog 主循环每小时把在线设备列表追加到 `run/online_hours.jsonl`(mtime 节流 ≥55 分钟);新增 `/api/online_hours` 聚合端点(按 mac/日去重计数,一天最多 24 小时);设备卡显示「今日在线 X 小时」——家长管控场景的核心指标。

### Changed

- **统计链路收口**(O2):`/api/stats` 新增 `source=dpi`——直接聚合 DPI 归因链(`run/stats.YYYYMMDD.jsonl`),今日柱状图与应用历史页从此**数字同源**(旧口径 iptables 计数器是 delta 语义,不能复用 aggregateToday,已绕开并用独立的按小时/按天累加)。前端「统计来源」下拉改为三态:**应用归因(DPI,默认)/ 全量(iptables) / Shadow 对比**;统计页自动刷新 60s→300s(O4,DPI 链 15min 粒度下 60s 轮询拿不到新数据)。
- **stats_v52 灰度旗标退役**(O3):`stats_v52_rc_control.sh` 的 enable/disable 维护的旗标文件在热路径已无任何读者——status/json 输出保留兼容健康面板,脚本头注明退役。

### Fixed

- **LSM 三方不一致收口**(v5.9.9 记录的遗留决策):删除 post-fs-data.sh 的部署块与 hotspotd build.sh 的编译块——hotspotd 链接的是恒 DISABLED 的 stub、.o 又被 zip 排除,两块均为误导性 no-op。源码保留,恢复条件写在注释里。

### Removed

- 盘点确认的零引用死代码:`stats_v52_gray_observe.sh`(灰度观察孤儿,连同单测)、`rc_selfcheck_v53.sh` / `hnc_cleanup_test_rules_v53.sh`(调用 v5.7 已删除的 /api/sqm)、`offload_ctl.c`(从不构建不随包,连同 tools/build.sh 分支)、前端 `restoreHwBanner` / `loadOuiDb` / `OUI_DB` 查库分支(功能已被服务端取代)、`TokensStore.Count/CountActive/Put`、`HistorySampler.PathForDate`。

---

## [5.9.93] - 2026-08-29

**v5.9.92 终审修复批**。两路并行终审(修复验证 + 接线/加固验证)发现 4 个 Critical——全部是 v5.9.92 自己新代码引入的,典型的"写完没实测"教训。全部修复;另含 4 个 Important/Minor。

### Fixed(Critical —— v5.9.92 引入)

- **热点接口偏好修复无效(C1)**:`hnc_json get-top` 返回的是 **JSON 字面量**(字符串值带双引号 `"wlan2"`——json_set.sh:555 的注释早就自证了这一点并专门做了解码桥,而新代码绕过了解码桥)。三处 `tr -d` 清洗都没剥引号 → device_detect 方法 0 的 `ip link show '"wlan2"'` 必败、**永不命中**,偏好功能依旧无效;watchdog 守卫的 `_pref` 与探测值永不相等 → 顶层 hotspot_iface 永久停更 + 每轮噪声日志。三处(device_detect 方法 0 + watchdog 两处)重写:tr 清洗改 POSIX `[:space:]` 类,后接 `case "$pref" in \"*\"*)` 剥引号。
- **monthly_quota 告警雪崩(C2)**:quota.go 的 dedup 键是四段式(`kind:档位:月:mac`),而 `loadRecentAlerts` 读回构造的是两段式(`kind:mac`)——键不同构、永不命中 → 每 5 分钟 tick 重复告警 + 重复系统通知(over 档含深夜),文件尾 50KB 窗口几小时内被刷满后连带 unknown_device/anomaly 的冷却去重一并失效,整个告警系统雪崩。修复:dedup 键去月段(月粒度由 `since=月起点` 天然保证);`loadRecentAlerts` 为 monthly_quota 补档位键特判,读回/写入两侧同构。
- **模板合并整条死链(C3)**:`/api/templates` 返回的是**裸的 名→对象映射**(顶层无包装键,server.go 直接 writeJSON 文件原文),前端却读 `d.templates` —— 恒 undefined,"换浏览器恢复"的整个卖点静默失败。改读 `d` 本身。
- **byte_sampler_source 层级读错(C4)**:该字段在 `SelfState`(`st.self.byte_sampler_source`),前端读 `st.byte_sampler_source` —— 恒 undefined,"字节全 0 时解释来源"的核心诉求不生效。改经 `st.self` 取值(self 块缺失时合理回落 `—`);查表与 warn 配色同步用 `bss` 变量(顺带消除一个因改写遗留的未定义变量引用)。

### Fixed(Important/Minor)

- **模板落盘单位错 8 倍**:saveTemplate 落盘时 `(t.down/8)` 把 Mbps 除回 MB/s 写进 `tpl_set` 的 `down_mbps`(契约是 Mbps;TEMPLATES 模型注释明确"内部全用 Mbps")——后端文件速率小 8 倍,与 localStorage 模型分叉。改传原值。
- **三处 UI 文案仍指向旧导入路径**(`etc/dpi_rules.json` → `etc/dpi_rules.d/99-user-custom.json`);tokens.go 删除 Put 后遗留的孤儿注释;state.go/types.go 的 byte_sampler_source 三值注释补 `tethering_bpf`。
- **makeAlertID 档位冲突**:monthly_quota 的 warn/over 同小时跨档时 ID 相同会让"标已读"一条双标 —— ID 构造带档位。

### 审查结论记录

v5.9.92 的 14 项声称中 10 项验证完全通过(whoami 接线/远程改名与应用限速契约/restart/save-iface action 化/ELF 校验语法/产物清单/死代码零残留/data-action 全接线/div 平衡);4 项如上修复。终审另确认两项此前版本的判断属实:`/api/templates` 响应形状、`device_detect iface` 的 5 分钟缓存使偏好生效最坏延迟 5 分钟(可接受)。

### 遗留(终审新发现,记录待办)

- monthly_quota 与 anomaly 的**配置写入链路**仍不存在(无 action/无 UI 表单/无 shell 写入方),用户开启需手写 `data/alerts_config.json` 且须同时满足 `enabled:true + limit_bytes>0` 哨兵——功能对普通用户仍不可达。这把"检测函数缺失"换成了"配置入口缺失",完整闭环需要 alerts_config 的 UI + action,评估为下一版本工作。
- clsact_ctl 边界校验存在 uint64 回绕缺口(畸形头部 `shoff≈2^64-1` 时和回绕成小值通过校验)与 sh_name/sh_link 未校验——威胁面不变(root 换 .o),纵深防御的下一步。

---

## [5.9.92] - 2026-08-29

**未完成功能清偿批**。三路并行盘点(Go 后端/前端/壳层与 C)列出的"值得补完"清单,本版全部落地:三个"用户可操作但静默无效"的真缺陷、七个"后端就绪差一根线"的接线、三个防御性加固,外加死代码清理与一处遗留决策收口。

### Fixed — 三个"静默无效"级缺陷(用户可操作、提示成功、实际永不生效)

- **DPI 规则导入按钮静默无效**(`bin/dpi_rules_import.sh`)。导入此前写 legacy 单文件 `etc/dpi_rules.json`,而 dpid 自 rc30.12.31 起优先读 `etc/dpi_rules.d/*.json`(99-user-custom 最后加载、可覆盖策展规则)且 service.sh 每次开机重同步该目录——**用户在 WebUI 导入规则库,看到"导入成功",规则永远不被读取**。导入/安装默认/重置全部改写 `etc/dpi_rules.d/99-user-custom.json`(与 service.sh 的保留机制、rule.go 的注释约定三方对齐),`--export` 改为聚合导出(用户导入 → 旧版单文件 → 模块默认)。
- **热点接口偏好是假功能**(`bin/device_detect.sh` + `bin/watchdog.sh`)。前端保存的 `hotspot_iface` 偏好,探测链完全不读;更糟的是 watchdog 每轮 init/迁移都用探测值**覆写**用户刚保存的值——"已保存"提示后 5 分钟内被冲掉。修复:探测链新增"方法 0"读偏好(接口存在且有 IPv4 才生效,防偏好指向已消失接口钉死模块);watchdog 两处覆写点加守卫——非 auto 偏好不覆盖,不一致时记日志。
- **monthly_quota 告警只差一个函数**(`src/dpid/alert/quota.go` 新建)。JSON schema、配置结构、默认配置、前端渲染分支(图标)自 v3.9 就全部就位,唯独检测函数从未写出——用户设了配额永远收不到告警。实现 `detectMonthlyQuota`:自然月窗口按天滚 `sumByMAC` 统计,`WarnAtPct`(默认 80%)预警 + 100% 超限两档,每月每档每设备最多一条(月粒度 dedup),超限档不受免打扰限制;接入 `Run()`。

### Added — 七个"后端就绪差一根线"的接线

- **远程 SPA 登出复活**:实现 server.go 注释里规划了一个版本的 `/api/whoami`(鉴权端点,返回 token label);`app.js` 的 `loadSessionInfo` 改走它——rc30.12.30 删除 health 的 session_label 后,登出按钮三个版本恒隐藏、`doLogout` 白写。
- **远程 SPA 补应用级限速 + 设备重命名**:两个后端 action 均非 loopback-only、一直是"后端允许、前端没做"(远程正是管孩子设备的主场景)。设备卡加 改名 / 应用限速按钮 + 两个处理函数(参数契约对齐 `actionDeviceRename` / `actionAppLimitSet`)。
- **self_attrib 明细手动清理入口**:「我的应用」设置区加"清理自学习明细数据"按钮(confirm → `self_attrib_purge` action)——该 action 自 v5.9.7 就绪,BUGSV5-TRIAGE 里计划的前端入口从未落地。
- **三个 dpid 指标首次上 UI**:DPI 进程卡新增"字节统计来源 · 规则覆盖"行——`byte_sampler_source`(为字节全 0 时解释"数据来自哪/为什么是 0",后端注释早就把这条产品需求写好了)、`unidentified_ratio`(规则覆盖率)、`evidence_summary.total`(证据账本条目数),均为后端已产出、UI 零消费的字段。
- **模板持久化双写**:save/delete 在写 localStorage 的同时落盘 `data/templates.json`(经 json_set.sh tpl_set/tpl_del,失败只提示不阻断);启动加载时合并后端模板(换浏览器/清缓存后恢复)。此前模板只存 localStorage——清缓存即丢、远程端不可见,而后端 `/api/templates` 端点在等一个永远没人写的文件。
- **重启服务 / 保存接口偏好改走后端 action**(`restart_service` / `hotspot_iface_set`):消除 kexec 直写 shell 的双写通道(同型双轨在 toggle-auth 上翻过 P0),接口偏好顺带拿到 action 侧的 15 字符校验。
- **ndpi-lab / json-health 两个子页补返回导航**(此前只能靠系统返回手势)。

### Changed — 防御性加固

- **clsact_ctl ELF 解析器越界校验**(v5.9.91 深扫的 I-10):`elf_load` 补节表边界校验(e_shoff/e_shnum/e_shstrndx、每节 offset+size 对文件大小;SHT_NOBITS 豁免)——畸形/截断的 .o 不再可越界读。
- **产物校验清单补 clsact 四件套**:`artifact_sanity_check.sh`(ZIP 级)与 `ci_preflight.sh`(工作区级 + 可执行位)均加入 `hnc_clsact_ctl/.o/watchdog/sync` 与 `debug_bundle.sh`——chmod 白名单漏项这类 v5.9.9 事故,打包层从此也有护栏。
- **ground-truth CI 死分支文档化**:`tools/ground_truth/` 于 v5.7.0-m2 被删,TOOLS_ZIP 三段(打包/校验/上传)自那以后恒空转。保留结构并在原位注明目录已删与恢复命令(`git checkout 4bb6f2b^ -- tools/ground_truth`),消除"读 CI 的人以为 zip 存在"的误导。
- **LSM 三方不一致收口**(遗留决策):删除 post-fs-data.sh 的部署块与 build.sh 的编译块——hotspotd 链接的是恒 DISABLED 的 stub(v5.8.7:真 loader 需无可用 Android 版的 libelf/libz),编出的 .o 又被 zip 排除,两块恒为误导性 no-op。源码保留作参考,恢复条件写入注释。

### Removed — 死代码清理(盘点"低价值可删"档)

前端三个空壳:`restoreHwBanner`(banner 已由 offload_status 驱动)、`loadOuiDb` + `deviceClassByMAC` 的 OUI_DB 查库分支(恒空对象,功能已被服务端取代);Go 四个零调用方法:`TokensStore.Count/CountActive/Put`(注释承诺"诊断/WebUI 用"从未兑现)、`HistorySampler.PathForDate`(跨二进制根本无法被 httpd 调用);脚本四个:`stats_v52_gray_observe.sh`(灰度观察孤儿,连同其单测)、`rc_selfcheck_v53.sh` / `hnc_cleanup_test_rules_v53.sh`(调用 v5.7 已删除的 /api/sqm)、`offload_ctl.c`(从不构建不随包,连同 tools/build.sh 的构建分支)。

### 未动项(有意)

- `SetEvidenceLedger` 注入通道 / `RunAlwaysOn` / `Contagion` 计数器等分叉遗产桩(CHANGELOG 有背书,立项再议);`requestSnapshotRefresh` no-op 与 `/api/self/attrib` 调试端点(成本近零,保留);shell 单测进 CI(需实测 ubuntu 兼容性,单独评估);`session_label` 恢复(已由 /api/whoami 落地替代)。

---

## [5.9.91] - 2026-08-29

**v5.9.9 复查 + 全量深扫批**。三个并行审查 Agent 验证 v5.9.9 修复的正确性(两路)并对全栈做新 bug 扫描(一路),修正 v5.9.9 引入的一个 Critical 断点,落地深扫发现的六个真 bug。同时把 module.prop 的 description 从"详细总结"重写为一行简介(那是用户在管理器里看到的简介位),完整更新历史补进 `webroot/changelog.html`(v5.9.4-v5.9.91 共 6 条用户向条目,该文件此前只到 v5.9.3)。

### Fixed

- **v5.9.9 新加的 clsact「检查/修复」按钮完全点不动**(`webroot/index.html`)。两个 case 被写进了 `e.target.closest('.set-row.clickable')` 分支,但按钮所在行是 `<div class="set-row">`(无 clickable)——点击落到后面的 `.btn[data-action]` 分支,那里没有 case,静默无效(连 v5.9.9 专门加的兜底告警都够不到,因为根本进不了 clickable 分支)。已挪到 `.btn[data-action]` 分支。**顺带发现同型的存量死按钮**:「热点接口偏好」保存按钮(`save-iface`)也在非 clickable 行里、handler 同样写错分支——一并修活。
- **hotspotd 接口重建后设备表冻结**(`daemon/hotspotd/hotspotd.c`)。`refresh_hotspot_iface` 只在接口**名字**变化时才重解析 ifindex,但 Android 热点重启是"同名接口销毁重建"(wlan2 down/up,ifindex 5→8)——名字不变、ifindex 变,旧缓存让 `ndm_ifindex(8) != g_hs_ifindex(5)` 把所有热点邻居事件当上游丢弃,设备表冻在重启前,直到接口改名。现在每次调用都 `if_nametoindex`(一次 syscall),顺带修掉失败时把 0 永久缓存住的问题。
- **restore_rules 空 iface 整链静默空跑**(`bin/tc_manager.sh`)。启动早期 `device_detect.sh` 探测失败时 `iface=""`,恢复链跑完、clsact 安装也拿空 iface 只打 WARN,watchdog 认为"恢复完成"实际什么都没恢复。补上与 `init_tc` 同款的空 iface 守卫(`return 1` 让调用方重试)。
- **clsact watchdog 探测序与热点进程不一致**(`bin/hnc_clsact_watchdog.sh`)。兜底探测 `wlan2 ap0 wlan1` 而 upstream.c 是 `wlan2 ap0 swlan0`——swlan0 机型(部分三星/LG)上 hnc_state 未就绪的启动窗口会把 BPF filter 挂到 wlan1(STA 接口),clsact_check 显示 [OK] 但拦不到任何热点包。对齐探测序。
- **hnc_json token 撤销对老数据"假成功"**(`daemon/hotspotd/tools/hnc_json.c`)。老版写出的 tokens.json 条目可能没有 `revoked` 字段,单 tid 撤销路径 `find_key` 未命中时 `return 0`——调用方把 rc=0 当成功,撤销被静默吞掉。未命中时改为在 token 对象收尾 `}` 前插入 `"revoked":true`。
- **evidence 账本热路径 O(keys) 回归**(`src/dpid/output/evidence_ledger.go`)。`enforceTotalLocked` 原版每条 Add 都全量重算总数,而这发生在 dpid 的 `w.mu` 持有期间——数百 pps 时临界区拉长一个数量级,直接放大 AF_PACKET drops。改 `runningTotal` 增量计数(O(1) 判断,超限才扫),Trim/驱逐同步扣减。
- **client 被驱逐时全局流计数漏扣**(`src/dpid/output/state.go`)。`evictOldestClientLocked` 整个 client(含其全部流)被删时没回扣 `totalActiveFlows`——计数单向正漂移,漂到恒超 `maxGlobalFlows` 后每包都进超限驱逐(O(客户端×流)),退化回分叉版的热路径问题。已回扣。
- **两处白名单的字面 `\n` 脏词**(`post-fs-data.sh` / `service.sh`,v5.9.9 引入)。chmod/chcon 续行被写成"反斜杠+字母 n"两字符而非真换行——列表多出一个词 `n`,`sh -n` 与 CI 均拦不住;hnc_clsact_ctl 不受影响但属脏代码且误导后续维护。已清理为规范续行。

### Changed

- **module.prop description 重写为一行简介**。此前四个版本把详细修复总结写进 description(用户在管理器模块列表里看到的简介位,已膨胀到数 KB)——这不是它该承载的内容。完整更新历史改由两处承载:`webroot/changelog.html`(用户向,UI 更新日志弹窗读取,本次补齐 v5.9.4→v5.9.91 共 6 条,该文件此前停在 v5.9.3)与 `CHANGELOG.md`(开发向,一直是最新的)。
- **json-health 入口与 nDPI 实验页加环境门禁**:两页面 100% 依赖 `window.ksu.exec`,远程浏览器打开就是全按钮报错的死胡同。json-health 入口默认隐藏、仅 KSU WebUI 环境显示;`ndpi-open` 非 KSU 环境点击提示"仅本机可用"。(httpd 路由保留——页面本身远程可加载,门禁的是入口与预期。)

### 审查结论记录(v5.9.9 修复正确性)

三路验证的完整结论:shell/部署侧 7 项中 5 项完全正确、2 项部分(clsact 白名单补对了但有 `\n` 脏词;json-health/ndpi-lab 路由生效但远程模式页面不可用且无门禁——均已在本版修正);前端 9 项中 7 项完全正确、clsact 面板重构"部分生效"(开关/自动检查/作用域全对,但两个按钮死接线——本版 Critical 修复)、json-health 入口"接线正确但无模式区分"(本版加门禁);versionCode 注入链(CI 走 build.sh、`-X` 变量名一致、前端回退闭环)验证通过。

---

## [5.9.9] - 2026-08-22

**全方位扫描修复批**。两路并行审查(前端接线深扫 / 死文件+假文件审计)后的修复,含一个让 v5.9.7-v5.9.8 主打功能完全失效的部署缺陷。

### Fixed

- **clsact BPF 在 v5.9.7/v5.9.8 实际不可用**(`post-fs-data.sh` / `service.sh`)。新加的 `hnc_clsact_ctl` 二进制没进那两处 `chmod 755 + chcon u:object_r:system_file:s0` 白名单 —— 从模块目录拷到 `/data/local/hnc/bin/` 后是 `644` + `system_data_file:s0`,而三处门控(`service.sh` watchdog 启动、`tc_manager.sh` 的 `_hnc_clsact_enabled`、`hnc_clsact_watchdog.sh`)全是 `[ -x ]` 判定 → **开了开关也全链路静默降级,用户看不到任何错误**。同型前科已有两次,就写在 `post-fs-data.sh` 的注释里:beta.1 漏 `hnc_tc_ingress` 导致上行限速失败、rc30.8 漏 `hnc_dpid_supervisor`/`hnc_watchdog` 导致后端起不来。
- **「导出诊断包」是死按钮**(`bin/debug_bundle.sh` 新建)。WebUI 从第一版起就调 `$HNC/bin/debug_bundle.sh`,但仓库里从来没有这个文件,点了必报错。现补上真实实现:环境摘要、配置/状态 JSON(password/pass/secret/token/pin/psk 与 `X-HNC-Local-Admin` 全部脱敏,`remote_tokens.json` 只留键名)、每个日志尾 400 行、`ip`/`tc`/`iptables`/`arp` 状态、进程与自检输出、clsact 状态,打成 `tar.gz`(tar 不可用则留目录形式)。
- **统计来源下拉完全失效**(`webroot/index.html`)。`onStatsSourceChange` 定义在主脚本的 IIFE 内部,而唯一调用点是内联 `onchange=` 属性 —— 内联属性只能在全局作用域解析,每次切换都是 `ReferenceError` 被 WebView 静默吞掉:localStorage 不写、图不重绘、无 toast。改为 `window.onStatsSourceChange = function …`(同文件其余 13 个内联 handler 都有 window 导出,只有这个漏了)。
- **clsact 面板三个问题**:① 旧「检查并修复」在检出缺失后**无条件**调 `clsact_repair` —— 开关显示 OFF 时也会安装内核 pref1 BPF filter + pin map,UI 态与内核态劈裂,且是未经用户同意的数据面变更;② `data-action="clsact_check"` 根本没有处理分支,点整行会落到委托兜底、弹出一个内容为字符串 `clsact_check` 的**假成功** toast(行内按钮的 `onclick` 又会让每次点击多弹一个);③ 状态行从不自动刷新,进设置页永远停在「—」。现在:查/修拆成两个按钮与两个独立函数、修复按钮仅在功能已启用且检出缺失时可点、进设置页自动查一次、关闭态直接显示「未启用」而不是四个 [FAIL](旧显示会让人以为功能坏了)、`checkClsact` 从 `init` 的 try 块内提到 IIFE 顶层(块级作用域 + 内联 onclick 有竞态窗口)。
- **点击委托兜底把「漏接」伪装成「成功」**。`toast(act, 'ok')` 是本次两个「点了没反应」缺陷(`clsact_check`、`modal-close`)能进版本的根因 —— 人工点测时都不像 bug。改为 `dbg(…, true)` + 红色 toast 显式告警。
- **配对失败弹窗的「关闭」按钮点不动**:`data-action="modal-close"` 全文件仅此一处且无处理器,其余 10 个弹窗关闭按钮都用 `modal-cancel`,是笔误。
- **关于页 versionCode 永久陈旧**。前端从 HTML 的 `data-vcode="580000"` 死属性读取,版本升了 code 不变,实机显示「v5.9.8 · versionCode 580000」。改为 `build.sh` 用 `-X main.versionCode` 从 module.prop 注入 → `/api/live` 返回 `backend_version_code` → 前端读后端值(缺失时回退旧属性)。
- **CSS 失效选择器**:`#dpi-ndpi-group` 在全文件无对应元素(规则名改过但旧选择器没删);同时补上当初漏进那条 padding 规则的四个同型 group(`dpi-cap-group`/`dpi-history-group`/`dpi-process-group`/`ndpi-lab-group`),它们的卡片内容同样会被 `overflow:hidden` 的圆角裁切。

### Removed

- **两个有害死文件**:`bin/webui_embed_json_health_entry.sh`(零引用,但内含 `sed -i` 会把 `module.prop` 的 version 篡改回 `v5.1.0-rc1-hotfix18.7`、versionCode 改 `509187`)、`tools/cleanup-b3-revert.sh`(要 `git rm bin/inject_version_to_docs.sh`,而该脚本自 v5.9.3 已接进 CI 作版本注入护栏,执行它会打断发布流程)。
- 三个零引用 selfcheck 脚本:`bin/rc13_release_resource_selfcheck.sh`、`bin/rc16_startup_selfcheck.sh`、`bin/rc17_startup_selfcheck.sh`(后者是 `rc17_process_health.sh` 的包装层,而 WebUI 直接调被包装的那个,绕过了它;`rc17_process_health.sh` 保留)。
- 三个死函数:`ndpiContinuousStatusBackend`(已被 `ReadObsBackend` 取代)、`restartServiceBackend`、`runBtnWithFeedback`。

### Added

- **`json-health.html` 从死页面接回**:此前它零链接、httpd 也没路由,唯一入口是上面那个从未被调用的注入脚本 —— 结果是 `json_health_panel.sh`/`json_diag_bundle.sh` 加 20+ 个 `stats_*` 脚本(约 288KB)构成一个自洽闭环却无任何 UI 入口。现在设置页诊断段加入口 + httpd 注册 `/json-health.html` 路由。
- `ndpi-lab.html` 补 httpd 路由(此前只能在 KSU WebUI 的 `file://` 同目录下打开,远程/浏览器访问 404)。
- 「读取 nDPI 状态」按钮补回(handler 与 `ndpiLabStatusBackend` 都是完整实现,只是没有按钮触发)。

### Changed

- 刷机包排除清单收紧:`patches/`、`tools/`、`daemon/**/web/`(已 go:embed,磁盘副本零读取)、各 `build.sh`/`Android.mk`/构建期 README、`*.patch`、历史审查 md(BUGSV5-TRIAGE / CODE-ARCHITECTURE-REVIEW / CODE-REVIEW-V2),约减 600KB。已核实 v5.9.7 的 clsact 四件套(`hnc_clsact_watchdog.sh`/`hnc_clsact_sync.sh`/`hnc_clsact_ctl`/`hnc_clsact.o`)全部不受这些规则影响,仍正常进包。

### 已知遗留(有意不在本版处理)

- 设置页「重启服务」与「保存热点接口」仍走 `kexec` 直调 shell,绕过了后端已有的 `restart_service` / `hotspot_iface_set` action(那两条路径有 auth/CSRF/ratelimit/audit 覆盖,shell 路径没有)。属架构层面的双写路径债,与仓库里记录的 toggle-auth 历史 P0 同源,单独处理。
- `daemon/hotspotd/lsm/` 的 BPF LSM guard 自 v5.8.7 起走 stub(恒返回 DISABLED),`bpf/*.o` 又被打包排除、而 `post-fs-data.sh` 仍有部署块 —— 三方不一致,需要一次性决策(修真 loader 或删部署块),不在本版。

---

## [5.9.8] - 2026-08-22

**v5.9.7 前后端接线复查批**。对 v5.9.7 合入的前后端接线做定向审查(前端契约、Go 计数、shell 数据流),修掉两个真 bug;前端契约检查全部对齐。

### Fixed

- **全局流计数单向漂移**(`src/dpid/output/flow.go` + `state.go`)。v5.9.7 的 O(1) 流计数只加不减:per-client 流表(64 条)满时,`observe` 内部驱逐旧流以腾位,但被删的流没有回扣 `Writer.totalActiveFlows` —— 忙设备上计数器持续虚高,提前触发全局流驱逐(`enforceGlobalFlowLimitLocked` 误判),加剧流表 churn 并影响后台流占比/持久化统计。`observe` 现在回报 `evicted` 条数,`RecordFlow` 精确回扣;`flow_test.go` 加回归断言。
- **clsact sync 的 awk 兜底提取 bug**(`bin/hnc_clsact_sync.sh`)。hnc_json 缺失时的兜底 awk 里 `gsub(/.*:.*"|^.*/, "", s)` 贪婪匹配会把整个 `"ip": "x.x.x.x"` 段删空,导致一台设备都同步不进 map。改为 `apply_device_rule.sh` `get_ip` 同款"定位 mac → 尾部找 `"ip":"..."` → 数字段提取"三段式,并做了示例数据冒烟验证(正确输出 192.168.43.88)。

### 审查确认无问题(前端契约)

- `checkClsact()` 与 `apiAction` 契约一致(成功返回解析后的 actionResp,失败 throw;`res.detail` 是 JSON 字符串,`repairRes.ok` 在 resolve 时恒 true);后端 `clsactCheckResult` 字段(ok/clsact/bpf_filter/map/watchdog/iface)与前端解析字段一一对应。
- `setTog($('#clsact-toggle'), !!cfg.clsact_bpf_enabled)` 与 `setTog(el, on, also)` 签名兼容(also 可选);`/api/config` 的 `clsact_bpf_enabled` 字段已赋值;设置页全局点击委托 `e.target.closest('.toggle')` 可达新开关;开关 aria-checked 与 `.on` class 切换逻辑对称。
- `clsact_bpf_enabled_set` 的前端 `enabled: 'true'/'false'` 字符串与后端 `p["enabled"]` 解析一致;三个新 action 均已注册 dispatch。
- sync.sh 在 `hnc_state=INACTIVE`(空 iface)时 `clsact_ctl check ""` 只报 map 态、不误判——map pin 存在才同步,语义正确。
- evidence 锁序为单向 w.mu→el.mu,无反向路径;`bpfObjGetInfoCall` 的 attr 布局(u32,u32,u64 @0,4,8)与 kernel ABI 一致。

---

## [5.9.7] - 2026-08-22

**三大未合并项补全批**(Go + C + eBPF + 前端)。把 v5.9.6 评估时拒收的三块(见该版"未合并"节)按批准方案补全落地;所有改动以本仓库为基线,不覆盖既有修复。

### Added

- **eBPF clsact T1 完整补全(opt-in, 默认关)**。这是本版最大的一块,补上了分叉的三层 no-op 之外的全部缺失:
  - `src/dpid/bpf/hnc_clsact.bpf.c` + `vmlinux_clsact.h`:修分叉字节序 bug(`skb->protocol` 是网络序,小端 arm64 上 `!= 0x0800` 恒真导致 IPv4 包永不打标,改为 `bpf_htons(ETH_P_IP)`);map value 语义明确为**完整 mark**(`0x800000+mark_id`,与 iptables/tc fw 值域一致);map 改用传统 `bpf_map_def`(SEC("maps"))——配合迷你加载器,不需要 BTF 解析。
  - **新 C 工具 `daemon/clsact_ctl/`**(~560 行):裸 bpf(2) syscall 迷你 ELF 加载器(读 ELF 节 → BPF_MAP_CREATE → patch `BPF_PSEUDO_MAP_FD` 伪指令 → BPF_PROG_LOAD,带 verifier log 输出)+ pin(`/sys/fs/bpf/hnc/ip_mark_map`)+ rtnetlink 挂载(clsact qdisc 幂等 + pref1 `direct-action` BPF filter,不依赖 ColorOS 魔改的 `/system/bin/tc`)。子命令:`install`/`check`(JSON 三态)/`repair`/`update`/`sync`/`uninstall`。**不链接 libelf/libz**(hotspotd v5.8.7 已验证该路不通)。
  - `bin/hnc_clsact_watchdog.sh`:从分叉重写——修其 **repair 子命令缺失 bug**(分叉的 httpd 调 `watchdog.sh repair iface`,脚本把 "repair" 当接口名死循环);探测/安装走 clsact_ctl;去掉 toybox 不支持的 `pipefail`;受开关门控,关闭即自行退出。
  - `bin/hnc_clsact_sync.sh`:从 devices.json/rules.json 提取 ip+mark_id,换算完整 mark 喂 `clsact_ctl sync`。
  - 挂点:tc_manager `init_tc`/`restore_rules` 尾部、apply_device_rule 规则变更后、cleanup/uninstall 精确卸载(不删 clsact qdisc——AOSP tether filter 共用)、service.sh 启动 watchdog、httpd `clsact_check`/`clsact_repair`/`clsact_bpf_enabled_set`(开关联动:开=拉起 watchdog,关=精确卸 filter+unpin)、WebUI 状态面板(qdisc/BPF/map/watchdog 四态)+ 开关行。
  - **CI 现编** `.o` 与 `clsact_ctl`(不提交预编译产物,与 PKG-1 教训一致);`rules.json` 默认 `clsact_bpf_enabled: false`。
  - **风险披露:clsact 未经真机验证**——默认关闭 + 全链路优雅降级 + 面板可查三态兜底;启用路径:设置页开开关 → watchdog 10s 内自装 → 面板验证。
- **DPI 2.0 证据账本(最小完成版)**。`output/evidence_ledger.go` 回移并修复分叉两缺陷:`maxTotal` 从未强制(现在超限丢最久无新证据的 key)、`Trim` 死代码(Flush 里低频接线 maxAge=1h)。**自定义 log-odds 权重表**(分叉从未设计):tls=2.0 / dns=1.5 / sni=1.0 / flow=0.5,Add 自动计权,ParentEventID 用事件指纹(flowKey/host)。三源接入:RecordDNS/RecordTLS/RecordFlow(均锁内 nil-guard,保住 v5.9.4 的 flowKey 锁外构造与协议前缀)。dpi_state.json 导出 `evidence_summary`(总量/按源/TOP apps)。有意不接线:SetEvidenceLedger 注入、contagion 计数器、三档采样(分叉自己都没接,Writer 无 accessor 的结构缺口记录在注释)。
- **tethering sampler 带护栏**。`bytestats/sampler_tethering.go` 回移 + `bpfObjGetInfoCall`(cmd 15)新增:构造时校验 map 实际 key_size/value_size(预期 16/32),不符即构造失败自动落 dumpsys;首次 GET_NEXT_KEY EINVAL 视为不可用。真实 AOSP map 若是 ifindex+MAC 布局,该后端会安全自禁用,**杜绝分叉版把系统 uid 当 App 归因的静默污染**。detect 链:ebpf→tethering→dumpsys。
- **全局流上限 O(1) 版**。`observe` 返回 created 标志、`evictOldest`/`globalEvict` 返回删除数,Writer 维护 `totalActiveFlows` 增量计数;`enforceGlobalFlowLimitLocked` 判断 O(1),超限才遍历驱逐——消除分叉版每包 O(客户端×流) 的热路径回归(与 v5.9.4 锁优化方向一致)。

### Changed

- 无行为变化项(除 opt-in 新功能外)。

### 测试

- 新增 `evidence_ledger_test.go`(per-key 滚动/maxTotal/权重表/Trim)、`flow_test.go`(created 标志/驱逐回报/globalEvict 预算)、`self_attrib_test.go`/`trim_test.go` 语义更新。go vet + test + android/arm64 交叉编译全过。

---

## [5.9.6] - 2026-08-22

**分叉源码级合并批**(Go + C,需 CI 重编全部二进制)。前提:找回了 5.9.91 分叉的完整源码树(`WorkBuddy/HNC/hnc-src`,与发布包逐字节一致),得以从"二进制 strings 考古"升级为真正的源码级 cherry-pick。经全面 diff 审查,按风险收益合并其高价值改动;**全部以本仓库为基线增量移植**,保住 v5.9.4 的 flowKey 协议前缀/锁外构造/self_attrib 签名去重/jsoncache 等修复(分叉版在这些位置是倒退的)。

### Added

- **DPI 抓包接口自动重绑**(`src/dpid/capture/rawsocket.go` + `cmd/dpid/main.go`,分叉线 v5.9.6)。`Handle.Rebind()` 新建 AF_PACKET socket→选 filter→bind 新 ifindex→锁内原子换 fd(旧 fd 关闭使 Run 的 recvfrom 收 EBADF 干净退出,返回 `ErrRebound` 让主循环 500ms 后用新接口重试);`rebindCheckLoop` 每 15s 检查三个条件——①解析出的接口名与当前不一致(AP 改名 wlan2→ap0);②同名接口 ifindex 变化;③**接口有流量但 DPI 零抓包持续 3 分钟**(读 `/sys/class/net/$if/statistics/rx_bytes` 交叉验证,覆盖 offload 抢包场景)。修"热点接口一切换 DPI 就静默失明且永不自愈"。
- **dpid 健康自报**(BUG-003)。dpi_state.json 新增 `health`("ok"/"degraded")、`stall_seconds`、`rebind_count` 字段,由 5s 看门狗维护(180s 无新包自动降级)。WebUI 的 DPI 徽标交叉校验(v5.9.3 前端修复)本就在等这两个字段,后端就位后前端无需改动即生效。
- **未识别字节占比指标**。Flush 时计算 `unidentified_ratio`(无 app 归因字节/总字节),量化规则集覆盖率。

### Fixed

- **上游接口流量误计为热点设备**(`daemon/hotspotd/hotspotd.c` P0-3 + `upstream.c` BUG-004)。hotspotd 从 `run/hnc_state`/`run/hotspot_iface` 正向确认热点接口(缓存 + ifindex 快速过滤,链路变化/SIGUSR1/周期检查时刷新);上游探测三处路径排除已知热点接口,黑名单模式额外排除 rmnet/wwan/eth 前缀。修"wlan0 同时被当作热点和上游"。
- **hnc_json 解析器三处真 bug**(`daemon/hotspotd/tools/hnc_json.c` CR-1)。①`find_key` 逐字符走并跳过字符串值——key 模式出现在字符串值里不再误匹配;②数组 add/del 改引号字符串精确匹配——旧 `strstr` 会把 `"foolbar"` 当 `"foo"` 已存在/误删;③`token_revoke` 用 find_key 定位指定 token 块内的 `revoked` 键——旧全局 `strstr` 可能改到别的 token;`token-revoke-all` 并入 `token-revoke` 无 tid 分支(shell 侧走 marker 桥不受影响,手工命令语义不变)。
- **IPv6 抓包能力谎报**(BUG-013)。`IPv6Capture` 不再硬编码,由 probe 真实探测(`/proc/net/tcp6` 系统级 + `/proc/net/if_inet6` 接口级)经 `SetMode` 透传。
- **应用级限速漏配**(BUG-011)。TLS SNI 命中现在直写 IP→app 反查表(`Record` 增加 `src` 字段区分 flow/tls),不必等下一次 flow 命中。
- **anomaly 解析加固**(`src/dpid/alert/anomaly.go` CR-3/CR-4/L-4):`jsonExtractString` 验证命中位置前导字符为 `{`/`,`(字符串值内的假命中跳过且越过闭引号);`jsonExtractDeviceBlock` 花号深度计数且字符串感知(hostname 含 `}` 不再截断);负号只接受在数字首位。
- **self_attrib 日志膨胀双保险**(BUG-002):单日 32MB 硬封顶 + `trimDailyFiles` 改 glob+文件名日期解析(名字不标准回退 mtime 与 30 天硬上限比)。**回移时修正分叉版两个 bug**:`TrimPrefix(base, prefix+".")` 前缀永不匹配导致按日期的清理从未生效;`time.Parse` 的 UTC 零点与本地 now 比瞬间在 UTC+8 时区会提前 8 小时误删保留窗口边界的文件——改为 YYYYMMDD 日期字符串比较(字典序即时间序),cutoff 取本地/UTC 两基较小者。
- **service.sh 最后一处 `_verify_pid`**(v5.9.5 回移漏掉的第 10 处:直启 dpid 的 pidfile 读取)。

### Changed

- **HTTP 安全响应头**(`daemon/hnc_httpd/middleware.go` `securityHeaders` 中间件,最外层挂载):CSP(取自分叉发布二进制中恢复的完整版:`default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://127.0.0.1:8444; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`)+ `X-Frame-Options: DENY` + `nosniff`。auth 失败的 401 响应同样带头。
- **token 有效期 60d→14d**(M-1;prune 90d→30d、撤销保留 30d→16d 同步对齐)。移动热点设备丢失/被盗场景下缩短未授权窗口;**行为变化:14 天不活跃的授权设备需重新配对**。
- **secret 缺失一律 fail-closed**(H-5)。local_admin.secret 不存在时所有 loopback 请求 401(唯一例外 `/api/health` 供 watchdog 监控)。取代 v5.9.4 的分级 fallback——敏感读白名单历史上已四次漂移,缺省拒绝才治本。
- **流表驱逐改进**(`flow.go`):cap 压力下先清掉全部 idle 流(旧实现一次只删一个),仍满员再按活跃度删最不活跃的(取代"删最旧")。
- **IPv6 病态包防护**(`capture/parse.go`):扩展头循环走满 nextHdr 仍是指示扩展类型(0/43/44/60)时跳过,而非带错误协议号继续。
- **self_attrib_purge action**:手动清空膨胀的 self_attrib JSONL(API 入口,`{"action":"self_attrib_purge"}`)。
- `cleanup_async.log` 收 0600(M-3,防 world-readable 日志泄审计信息);`hnc_ipc` 的 `HNC_SOCK` 环境变量覆盖限定必须 `/data/` 前缀(防攻击者指向任意 socket 路径)。

### 未合并(有意,附原因)

- **eBPF clsact 整链**(bpf 程序/tc_manager 安装/watchdog/httpd check/前端面板):分叉的 `hnc_clsact.bpf.c` 有字节序 bug(`proto != 0x0800` 在小端 arm64 恒真,IPv4 包全部提前返回,打标永不执行),且 `ip_mark_map` 无 userspace 写者(tc_manager 里是 TODO 空壳)、map 无 pin、卸载不回收 watchdog 与 filter——三层叠加的 no-op。需先修字节序(`bpf_htons(ETH_P_IP)`)并设计 map 写者/pin 生命周期,作为独立 feature 另立版本。
- **DPI 2.0 证据账本**(`evidence_ledger.go` 等 ~300 行):`LogOddsDelta`/`ParentEventID` 声明后全树零写入、`Trim` 无调用者、`maxTotal` 从未强制、`RunAlwaysOn`/`SampleOneshot`/`RecordContagionFP/FN` 均未接线——半成品,热路径还有每包双锁+分配回归。立项时重做。
- **tethering sampler**(`bytestats/sampler_tethering.go`):AOSP tethering stats map 的 key 疑似上游 ifindex 而非 uid,分叉注释自己都含糊;未真机验证 key schema 前不收,否则会把系统 uid 当 App 归因。
- **全局流表上限**(`enforceGlobalFlowLimit`):分叉实现是每包 O(全部客户端) 遍历(锁内),明确的热路径回归;上限 512 也偏小。改造为 O(1) 计数或定时器驱动后再收。

---

## [5.9.5] - 2026-08-22

**分叉线加固回移批**(纯 shell / 前端,零 Go、零 C,不重编二进制)。来源:用户提供的 `HNC-v5_9_91-arm64` 构建包——一条从 v5.9.3 分叉出去的平行开发线(自带 v5.9.4→v5.9.91 共 7 个小版本)。逐文件 diff 审查后,回移其 shell 层的安全与健壮性修复;两条线的修复集零重叠(该分叉不含本仓库 v5.9.4 的 13 项审查修复,本仓库亦不含其下列改动)。

### Fixed

- **H-6:PID TOCTOU 防护**(`service.sh`)。5 处 pidfile 读取(hotspotd 去重 / httpd 运行时替换 / hotspotd 启动等待 / watchdog 去重 / dpid launcher 去重)从裸 `cat pidfile` 改为先验 `/proc/$PID/cmdline` 含预期二进制名再信任——防止 PID 被回收后 `kill -9` 误杀无关进程。
- **锁 stale 重查**(`bin/hnc_lock.sh`)。抢锁失败时 stale 检查从"仅第 20 轮查一次"改为"第 20 轮起每 10 轮重查";长等待期间持锁者恰好崩溃,不再白等到底。mac 锁与 gate 锁两处都修(分叉线只修了 mac 处,gate 处为同型补齐)。
- **offload 限额恢复的 MAC 匹配过宽**(`service.sh`)。`[0-9a-fA-F:]{17}` 会匹配任意 17 个 hex/冒号字符(如 `:::::::::::`),改为精确的 6 组 hex 对 `([0-9a-fA-F]{2}(:...){5})`。
- **json-health H-5**(`webroot/json-health.html`)。JSON 起点探测 `replace(/^.*?(\{)/s)` 在前缀文本本身含 `{` 时会误匹配,改为 `search(/\{\s*"/)` 精确找对象字面量起点(两处)。
- **设置页 debug-bundle 行脱离卡片**(`webroot/index.html`)。div 嵌套错误让"导出诊断包"行游离在 `setting-group` 容器外,归位到维护卡片内。
- **emit_err JSON 引号**(`bin/cleanup_offline_devices.sh`)。错误消息的 JSON 引号由格式串统一补,调用方不再手拼。

### Changed

- **rules.json 读取统一走 hnc_json**(`service.sh`)。remote_enabled / hotspot_auto 三处读取改 `hnc_json get-top` 优先 + 原 grep 兜底,与 rc30.12.18 后其余脚本的单源化方向一致。
- **stats 系列去 eval**(`bin/stats_sample.sh`、`stats_shadow_sample.sh`、`stats_health_summary.sh`、`stats_v52_device_check.sh`、`stats_v52_diag_bundle.sh`、`stats_v52_rc_smoke.sh`)。`eval "$STATS_ALL_CMD"` 与 outvar 模式(`eval "$outvar=\$out"`)全部改为直接执行 / stdout 捕获 `$(...)`,消除 shell 注入面与转义陷阱。
- **新装默认开认证**(`post-fs-data.sh`)。默认 rules.json 的 `auth_required` 从 false 改 true(rc30.12.18 起后端已是"默认拒绝"语义,这让配置面与现实一致;存量装机由 service.sh 的单向迁移处理,不受影响)。
- **开机日志三级轮转**(`post-fs-data.sh`)。boot.log 超限时从单级 `mv .log.1` 改三级轮转(.log.2 删、.log.1→.log.2、.log→.log.1),保留更多启动期历史;`wc -c` 输出加 `tr -d ' '` 兜底。
- **路径引号加固**(`service.sh` / `post-fs-data.sh`)。两脚本全文未加引号的路径变量补引号。
- **HNC/HNC_DIR 双变量名统一**(`bin/hnc_common.sh` / `bin/hnc_constants.sh`)。`HNC_DIR` 优先、回退旧名 `HNC` 并双向设好,6 个仍用旧名的脚本与 25+ 用新名的脚本互不影响。
- **cleanup 清单补 hnc_launcher**(`bin/cleanup.sh`)。模块停用时 pkill 漏掉 C 启动器。
- **dpi_rebind IFACE 白名单**(`bin/dpi_rebind.sh`)。接口名过 `^[A-Za-z0-9_.:-]{1,32}$`,与 hnc_httpd `ifaceNameRE` 同字符集。

### 未回移(有意)

- **eBPF clsact T1 ingress**(分叉线的 v5.9.9/v5.9.91 主线):功能不完整——`_hnc_update_clsact_map` 是 TODO 空壳(map 无写者)、`hnc_clsact_watchdog.sh` 不被 cleanup/uninstall 回收(模块停止后 BPF filter 与看门狗进程残留)、`tcx_spike_test.sh` 引用的二进制未随包发布。等上游补完再评估。
- **仅存在于其 ARM 二进制的改动**(DPI 2.0 证据账本 / 自动重绑 / clsact_check API 等):分叉线未发布源码,无法审计与重编,不做二进制级混包(与仓库"CI 重编 + 源码指纹护栏"的发布纪律冲突)。

---

## [5.9.4] - 2026-08-22

多 Agent 协同代码审查(安全 / 性能与网络逻辑 / 可维护性 / 前端体验四个并行审查,只保留高置信度问题)的修复批。共 13 项,全部为 Go(hnc_httpd + dpid)与纯前端改动,不涉 C;二次审查(两个独立审查 Agent 逐项核对)确认修复生效、无新回归。

### Fixed

- **WebUI 内联 onclick 拼接外部可控值(XSS)**(`webroot/index.html`)。三处:① 候选 app 审批行的 `appsCandPromote('...')` / `appsCandReject('...')` 把 apex(热点客户端 SNI 观测值——**陌生设备连入热点即可控制该字段**)拼进内联事件属性的 JS 字符串;② export 打包结果与历史列表的 `appsDownloadExport('name','url')`(name 含用户可控 notes)。`appsEsc` 把 `'` 转成 `&#39;` 在 innerHTML 上下文有效,但事件属性里 HTML 实体会被先解码回 `'` 再交给 JS 引擎,转义形同虚设——正是 6301 行注释自己警告过的威胁模型在 onclick 上下文的漏防。修复:外部值一律放 `data-*` 属性(属性上下文转义有效),onclick 只传 `this`,与 alert-row / fw-excl-list 的既有安全模式对齐;目标函数改从 `getAttribute` 取值。另补 6811 行错误消息 `e.message` 漏转义。
- **鉴权敏感读白名单漂移**(`daemon/hnc_httpd/middleware.go`)。`isSensitiveReadPath` 漏登 `/api/self`、`/api/self/ifaces`、`/api/self/attrib`(uid 归因的本机 App 流量元数据)、`/api/exports` 与 `/api/exports/<name>`(导出 zip 含 dpi_state/SNI 全景)、`/api/sla`、`/api/events`——在 `local_admin.secret` 缺失的升级窗口内,这些端点会被 loopback 分级 fallback 匿名放行,本机低信任 App 无 root 即可拉取全部流量识别数据。这是该白名单历史上第四次同类漂移(注释自述前三次),已按 server.go 路由注册逐条补齐并加回归测试锁定。
- **HTTP→HTTPS 重定向的开放重定向**(`daemon/hnc_httpd/main.go`)。重定向 target 直接由 `r.Host` 构造,发 `Host: evil.com` 的请求会拿到 `https://evil.com:8443/...` 的 301(钓鱼跳转)。改为优先用连接实际到达的本地地址(`http.LocalAddrContextKey`),Host 仅当为合法 IP 时采用,否则回退 bind 地址。
- **flow key 不含协议,TCP:443 与 QUIC UDP:443 混为一条流**(`src/dpid/output/state.go`)。现代 App 同远端 IP 双协议并存是常态,混流会污染 packets/bytes/pps EMA(voice_call 检测输入)与后台流占比。flowKey 加 `T|`/`U|` 协议前缀;已核实 flowTracker 全部逻辑只把 key 当 map 键、无解析,改格式零影响。
- **dpi_history 超 10MB 整日数据被静默丢弃**(`daemon/hnc_httpd/api_dpi_history.go`)。注释写"Truncate read at 10 MB",实现却是 `return nil`——单日文件超限时该日全部数据丢弃,7 天趋势图静默缺天。改为 `io.LimitReader` 真截断读,与注释语义一致。
- **audit.log 写失败被完全吞掉**(`daemon/hnc_httpd/audit.go`)。安全审计关键路径的 `WriteString` 错误既不返回也不打日志,磁盘满时审计静默丢失。改为 `log.Printf` 告警。
- **x/crypto 依赖近两年未升级**(`daemon/hnc_httpd/go.mod`)。v0.31.0(2024-12)→ v0.55.0,go 指令 1.25.0,CI `go-version` 与 README/build.sh 版本引用同步。

### Changed

- **/api/live 轮询热路径加 JSON 缓存**(`daemon/hnc_httpd/jsoncache.go` 新文件)。WebUI 状态条 1-2s 轮询一次的端点此前每请求同步读+解析 devices/rules/device_names/dpi_state/capabilities 多个 JSON(开 self-capture 后 dpi_state 可达上百 KB)。新增 mtime+size 失效的缓存(写入方均 tmp+rename 原子发布、最快 5s 一刷,命中率天然高),读后二次 stat 防竞态、错误不缓存;`currentHotspotIface` 改方法后与 `buildDevicesPayload` 共享同一份缓存,顺带消除 rules.json 双读。缓存值跨请求共享,已核实全部 6 个调用点只读不写。
- **RecordFlow 热路径锁范围收缩**(`src/dpid/output/state.go`)。flowKey 拼接与 `remoteIP.String()` 移到 `w.mu` 之外(capture 回调侧本就有 `net.IP`),`applyRuleHitLocked` 的 IP→app 记录改用预算好的字符串——消除每包级事件在全局锁内的多次分配,降低 AF_PACKET kernel drops。
- **self_attrib 削写放大**(`src/dpid/output/self_attrib.go`)。旧实现每 5s 把 `/proc/net` 全量连接整行追加 JSONL,空闲设备一天 ~17k 行全量快照。新增连接集签名(proto|local|remote|uid 排序指纹),与上次写入相同则跳过追加;聚合路径(ActiveConns/TotalConns/Pkg 回填)不受影响照常每 tick 执行。
- **WebUI 可访问性与文案**:移除 `user-scalable=no`(WCAG 1.4.4,允许双指缩放);nDPI 采样倒计时的三处残留英文改中文。

### Internals

- 删除自制 `intToStr` / `jsonInt`(均等价 `strconv.Itoa`)与 `var _ = io.Discard` / `var _ = filepath.Join` 占位 import。
- `api_v5.go` 8 处手写响应头统一走 `writeJSON`(含两个错误分支的 Content-Type 不一致)。
- 五个同构布尔开关 action 收敛为 `actionSetTopBool` + `parseEnabledParam`;函数内 `regexp.MustCompile` 提升为包级(`ifaceNameRE`),`actionPairRevoke` 复用 `tokenRevokeIDRe`(校验等强或更强)。
- 新增 4 个回归测试:`middleware_test.go`(敏感端点清单锁定+前缀反例)、`jsoncache_test.go`(命中/失效/坏 JSON 不缓存)、`api_dpi_history_test.go`(截断行为)、`self_attrib_test.go`(签名顺序无关性)。

---

## [5.9.3] - 2026-07-27

用户提供的真机缺陷清单(BUGSv5,15 条)的第一批止血。分诊结论见 `BUGSV5-TRIAGE.md`(still_open 10 / partial 5 / fixed_in_repo 0,6 条推翻或改写了原归因)。

本批**只含 shell / 前端 / 文档**,零 Go、零 C —— 失败也只回到现状,不会更糟,无真机验证前置。dpid 核心批(BUG-001 网卡重绑等)与 hotspotd 批分别排在 v5.9.4 / v5.9.5,后者失败模式是"0 设备",必须能独立回滚,故不与 dpid 批混。

### Fixed

- **日志轮转的 inode 黑洞**(`bin/log_rotate.sh`,BUG-014 步骤1)。旧实现 `mv foo.log foo.log.1` 的前提是"进程用 append 模式,mv 后下次 open 走新文件"——这只对每写一行重开文件的 shell 成立。五个长驻 daemon(dpid / httpd / hotspotd / watchdog / launcher)的 stdout/stderr 都是 spawn 那一刻一次性打开的 O_APPEND fd,永远不会重开:mv 只改目录项不动 inode → 轮转后 daemon 继续往 `foo.log.1` 里写(真机实测 dpid 的 fd 1/2 双双指向 `dpid.log.1`),而 WebUI 日志页读的是那个空的新 `foo.log`;再轮两次,`rm -f $f.2` 会 unlink 掉仍被持有的 inode → **日志彻底消失,磁盘空间也不释放**(inode 到进程退出才回收)。改为 copytruncate(`cp` + `: > "$f"`),inode 不变,所有写者都是 O_APPEND,truncate 后写位置回到文件头不留稀疏洞,一处修好全部长驻 daemon。`cp` 与 truncate 必须 `&&` 串联:cp 失败(磁盘满/只读)时绝不能截断原文件,否则从"日志没轮转"升级成"日志被清空"。代价是 cp 与 truncate 之间新写入的几行会丢,日志场景可接受。
- **`json_legacy_fallback` 计数把"键不存在"当故障**(`bin/json_set.sh`,BUG-008,归因反转)。`hnc_json` 用 rc=3 表示"键不存在"——这是正常结果不是故障。三个 reader wrapper(`top_get` / `device_get` / `name_get`)用 `if ! ...` 把 rc=3 和 rc=1(锁超时)/ rc=2(文件缺失或 JSON 非法)/ rc=127(helper 不可用)一视同仁地计数并回退 legacy reader。而热路径上"键不存在"是常态(`device_detect.sh` 每轮对每台未命名设备 +1、`apply_device_rule.sh` 一台无延迟设备 +5),于是该计数变成只会单调猛涨的无意义大数,`api_sla.go` → WebUI 把它当健康指标展示,同时让"计数长期为 0 才能退役 400 行 legacy writer"的退役条件永远不可能达成。现在 rc=3 按空答案 `exit 0`(不计数、不回退),只有 1/2/127 等才继续计数并回退。**写路径未动**。
- **目录权限 0777**(`post-fs-data.sh` / `service.sh` / `bin/json_set.sh init_dirs`,BUG-009)。根因是引导脚本继承 magiskd/KSU 的 `umask=0`,裸 `mkdir -p` 建出来就是 0777、裸 `>` 建出来的文件就是 0666——仓库里一处 `chmod 777` 都没有。现在显式设 `umask 022`,凭据目录(`$HNC_DIR` / `data` / `logs` / `run` / `.backup-*`)再显式 `chmod 700`。`run/local_admin.secret` 文件本身早已是 0600,但目录 0777 且无 sticky 位时别人可以直接 unlink 掉它再写一个自己的,伪造 `X-HNC-Local-Admin` 拿到 root 级写 API——**收目录才是真正的修法**。`service.sh` 也必须收:WebUI 的"重启后端"是直接 fork `service.sh`、根本不经过 `post-fs-data.sh`。
- **portal 残留文件永不清理**(`bin/cleanup.sh` + `post-fs-data.sh`,BUG-010)。portal 是 v5.8.9 的实验分支、最终未合入 main,在 `run/` 留下 `portal_pending.json` / `portal_sessions.json`。`run/` 的清理是白名单式逐项 `rm`,历来不含 `portal_*`,三种 mode 一个都清不掉,只有 `uninstall.sh` 的 `rm -rf run/` 会带走——而日常清理和 v5.8.9-portal → v5.9.x 的升级路径都不走那条。两处都带守卫:portal 若将来真的合入 main(`bin/portal_manager.sh` 会存在)则绝不删,否则每次开机清空会话表 = 用户被强制重认证。
- **tc 快照与真实 tc 树失联**(`bin/cleanup.sh` + `bin/apply_app_limits.sh`,BUG-012 步骤1)。`run/tc_state.json` 的唯一写者是 `tc_state_snapshot.sh`,而它的触发全挂在 `tc_manager.sh` 的命令分发器上。有两条路径真改 tc 却完全绕过分发器:① `cleanup.sh` 走自己的 tc 删除路径(删完 root/ingress/ifb0,快照仍写着 `htb_ready:true`,与真实的空树完全相反);② `apply_app_limits.sh` 被 watchdog 每 30s fork,自建一整套 iptables + tc 规则(真机实测快照停在 9 天前)。cleanup 侧无条件同步刷一次;apply_app_limits 侧做**条件触发**,签名只取 `classid=rate` 集合——刻意排除 IP 列表,那些只改 iptables MARK 规则、tc 的 class/qdisc/filter 一个字节都不变,算进去会让 dpid 每观测到一个新 IP 就误触发,每天多 2880 行日志噪声。两处都同步跑而非 `( ... ) &`:调用方(httpd 的 `CombinedOutput` / watchdog 的 `io.Discard`)都会为非 `*os.File` 的 Writer 建管道,后台子 shell 继承写端会把 `Wait()` 挂死。
- **诊断脚本对 DPI 恒报 MISSING**(`bin/diag/diag.sh`,BUG-007 A,实际代码 bug 而非文档问题)。① `dpi_state.json` 读的是 `data/`,但 dpid 一直写 `run/`(`main.go` 的 `stateFileName`,httpd 侧 `api_dpi_v53.go` / `api_self.go` / `api_export.go` / `server.go` 也全部读 `run/`)→ 该段对任何机器恒定输出 `MISSING`,把正常运行的 dpid 误报成挂了;② dpid 日志读的是 `logs/hnc_dpid.log`,实际名字是 `logs/dpid.log`(`dpid_supervisor` 的 `dpidChildLog`、`hnc_dpid_guard.sh`、httpd `allowedLogs` 三处一致)→ 该段永远空白。两处都改为新路径优先、老路径兜底,并打印实际命中的路径。
- **README 死链与版本占位符**(`README.md` + `.github/workflows/build.yml`,BUG-015)。两处 Releases / Issues 链接仍指向 `hnc-v5`(仓库早已是 `hnc-v6`),"详见 HACKING.md" 指向不存在的文件;更要紧的是 `bin/inject_version_to_docs.sh` 从 rc30.12.34 就写好了却从未被任何地方调用过,而 `README.md` 又不在刷机 zip 的排除列表里 → **用户装机后看到的"版本"栏一直是字面 `{{VERSION}}`(`{{DATE}}`)**,而 `module.prop` 已经是 v5.9.x。现在接进 `build.yml`,排在 Package zip 之前,三步自证:注入 → `--check` 确认占位符消失 → 带 `HNC_RELEASE_CHECK=1` 再跑一次版本护栏。**只改 runner 工作区,绝不 commit 回仓库**——一旦把注入结果 commit 进去,下次 inject 就走 noop 分支,版本号会永久锁死在某个旧版,这是本条最危险的误修法。

### Added

- **DPI 徽标交叉校验**(`webroot/index.html`,BUG-003 第2层)。dpid 的 `mode=ok` 语义只是"AF_PACKET socket 开成功了",整个 attempt 生命周期内不复查流量;三个 watchdog 也全部只看进程存活。真机上 `mode=ok` 与 `stats.packets=0` 同时成立了 5 天,UI 却一直显示绿点"正常 · 抓包中"——**徽标零交叉校验是这 5 天没人察觉的直接原因**。判定优先级:① 后端自报 `stall_seconds > 180` 或 `health=degraded/stalled` → 失效;② 后端明确自报 `health=ok/healthy` 且无 stall 信号 → 信后端,不再推断;③ 后端还没这两个字段(当前版本)→ 用 `packets × uptime_s` 推断,跑满 5 分钟仍零抓包即判失效。字段缺失(undefined / null / 非数字)一律返回 null 退回改动前行为,**绝不因为读不到字段就报警**。新增 `mode-stall` 橙色徽标(与 dpid 自报的 `blind` 区分:blind 是后端自报,stall 是前端推断),侧栏圆点与状态文案同步转 warn,文案引导"重新绑定 DPI"。纯前端独立判定、不依赖任何后端新字段,所以能先于 dpid 批发出去;下一批给 dpid 加 `health`/`stall_seconds` 后可平滑共存。
- **上行限速旁的 offload 行内提示**(`webroot/index.html`,BUG-005 ①)。上行限速失效最常见的外部原因是硬件 offload 把转发路径从 tc 手里抢走,而 v5.9.1 的顶部横幅只在 ACTIVE 弹、且在 page-devices 顶部——用户滚到设备卡时早已出视口。这里在操作点旁补一行常驻提示,ACTIVE 与 CAPABLE 两态都提示;上/下行本身不可用时不显示(那两条 warn 更准确,不叠三行噪音)。
- **`check_offload.sh` 第四态 CAPABLE**(BUG-005 ②)。原判定是流量门控的(5 秒内增量 ≥1MB 才 ACTIVE),用户"设了上行限速但当前没跑流量"时必然落 IDLE,状态行永远显示"未在转发",排障分不清"没能力"和"有能力但此刻闲着"。新增不依赖流量的只读静态探测:tc filter 链里挂着 AOSP 的 `schedcls/tether_{upstream,downstream}{4,6}`,或 tether `limit_map`/`stats_map` 里已有 ifindex 条目。NOMAP / ACTIVE / IDLE 三态的判定条件与上版**完全一致**,CAPABLE 只从原本会输出 IDLE 的那部分细分出来。**不报警、不弹横幅**——一旦把 CAPABLE 接成弹窗条件就退回 v3.4.1 那个"map 存在就报警"的误报老路。已核实 httpd 的 `runOffloadCheck` 是整词匹配(`active`/`warning`/`bpf_on`/`offload_on`),`capable` 不在表里,老后端拿到也只会当未知态忽略。
- **应用级限速失效不再静默**(`bin/apply_app_limits.sh`,BUG-011 连带)。`ip_app_map.flat` 的唯一生产者是 dpid 主抓包路径上的 `IPAppMap.Record`;dpid 一旦选错网卡或接口重建后不重绑(BUG-001),这张表就恒空,而旧代码只 log 一行普通句子后 `exit 0`,对 watchdog 看起来完全成功。用户侧观感是"应用级限速配了但毫无作用"却完全不知道断在哪一环。现在打一条固定可 grep 的 `HNC_APP_LIMIT_INACTIVE`,并在 `run/app_limits_inactive.marker` 落首次失效时间戳 + 连续失效轮次(30s 一轮,streak × 30 秒即失效时长),日志直接指向排查点"`run/dpi_state.json` 的 `stats.packets` 是否在涨"。
- **tc 快照新鲜度判定**(`bin/diag.sh` + `bin/json_health_panel.sh`,BUG-012 步骤2)。`tc_state.json` 是纯事件驱动快照、自身无心跳,稳态下几天不更新是设计不是故障;但两个消费端只判"文件存在"就报健康,直接 `cat` 快照排障会被几天前的数据误导。加 900s 新鲜度提示,措辞明确写"**陈旧不代表 tc 树有问题,以 `tc qdisc show` 为准**"。刻意不把陈旧算进 OVERALL,也刻意不改 `has_tc_state` 的语义(`json-health.html` 仍按它渲染)——拿设计行为造假告警是另一种 bug。
- **版本护栏加文档占位符检查**(`bin/version_consistency_check.sh`)。构成注入护栏的另一侧:`HNC_RELEASE_CHECK=1`(打包/发布路径)→ fail,平时/本地开发 → warn(仓库里保留占位符是正常状态)。刻意不拿 `GITHUB_REF=refs/tags/v*` 自动升级成 fail——本步骤在 `build.yml` 里排在打包之前而注入发生在打包步,tag 构建跑到这里时占位符本来就还在,自动 fail 会把"步骤顺序"误报成"文档没注入",直接卡死发布。扫描清单直接从 inject 脚本的 `DOC_FILES` 读取(读不到再退回硬编码),避免两处清单各写一份互相漂移。

### Internals

- **新增 28 条单元断言**:`test_json_set_miss_rc3.sh`(7)、`test_dir_permissions.sh`(7)、`test_log_rotate.sh`(+3,含 inode 不变断言)、`test_app_limits_visibility.sh`(11)。两条"新测试能抓住旧 bug"的反证已实测:旧 `json_set.sh` 把 rc=3 计进 fallback;旧 `log_rotate.sh` 轮转后 inode 变化(1925298→1925314)且被持有的 fd 写进 `foo.log.1`。
- **两个 diag 脚本的分工写进各自头部**(BUG-007 B)。此前 README 与 COMPATIBILITY 各指一个,用户以为是同一个东西写错了路径。`bin/diag.sh` = 逐项判定型自检(OK/WARN/FAIL + 退出码语义,回答"现在健不健康");`bin/diag/diag.sh` = 环境信息转储型(不判定、不返回错误码,回答"这台机器是什么环境")。互补不互替,报兼容性问题时建议两个都跑。
- **`ARCHITECTURE.md` 逐行勘误**:路径、文件名、daemon 职责与实际代码逐条核对后订正,并补齐 v5.7 → v5.9 期间新增的运行时文件与数据流说明。

验证:`sh -n`(全部改动脚本)全过;`node --check` ×2 全过;HTMLParser 标签平衡 0 错、与上版基线增量为 0;`build.yml` 经 YAML 解析确认新步骤落在 build job 内且顺序正确;`sh test/run_all.sh` 失败集与基线**完全一致**(16 项,均为容器缺 `/system/bin/sh` 等既有问题),201 passed / 214 total(上版 173 / 186),新增 28 条全绿、0 新失败。

真机回归点:轮转后 `ls -i logs/*.log` 确认 inode 不变且 daemon 仍写主文件;`stat -c %a /data/local/hnc/{,data,logs,run}` 应为 700 而 `bin`/`api`/`webroot` 仍 755 且脚本可执行;诊断包 DPI 栏不再 MISSING;`json_legacy_fallback.count` 不再随时间猛涨;应用限速未生效时 `logs/app_limits.log` 能 grep 到 `HNC_APP_LIMIT_INACTIVE`。

---

## [5.9.2] - 2026-07-26

用户预览确认后的界面视觉/性能优化合入(纯前端,不重编二进制),外加 P2/P3 待办排期文档。预览版基于旧基线,故按"A 类纯视觉增量逐项移植"执行(v5.9.1 已有更优实现的 B 类跳过防回退,预览 mock 层 C 类零携带)。

### Changed
- **backdrop-filter 收敛 20→8 处声明**(`webroot/index.html`)。仅保留 header/底部导航/弹窗遮罩三处毛玻璃(半径统一 `--blur-chrome`/`--blur-backdrop` token);`.glass*`/`.toast`/`.dpi-active-card` 去 blur 用上调底色不透明度补偿——设备列表滚动不再逐卡逐帧计算模糊,帧率收益最大的一项。暗色主题的独立 background 覆盖单独补偿(`.glass-liquid` 0.72→0.86、`.glass-inset` .05/.02→.07/.035);`.dpi-active-card` 只删 blur 不动渐变(其亮色被整体覆盖规则接管,预览版的补偿值只作用于暗色且方向相反)。
- **暗色对比度上调**:`--text-2/3/4` 各上调一档、分隔线 .08→.10;v5.9.1 新增的纵轴刻度标签/明细表空态文字连带受益。
- **动画时长 token 化**(`.bottom-nav`/`.nav-indicator`/`.dbgbar`);删除 `.dpi-rank-bar` 的 `width 600ms` 死过渡(元素每轮 createElement 新建,过渡从未触发过)。
- **触控目标外扩**:页签/设备改名铅笔/横幅关闭/调试条关闭四处 `::after` 外扩 8px 命中区,视觉不变。
- **首屏骨架卡**:设备列表首次拉取前显示 3 张 shimmer 骨架,不再闪"暂无设备";加载失败也会在 finally 后落到真实空态,不会永久骨架。
- **统计图占位幽灵柱**:进页/空数据时显示 24 根呼吸幽灵柱 + 居中提示,不再是纯空白;提示文字带 `z-index:2`(v5.9.1 的 `.bar-col` 有 `z-index:1`,预览版原样移植会被幽灵柱盖住——移植期发现的适配点)。
- **prefers-reduced-motion 补覆盖**:新增的 `skelSweep`/`ghostPulse` 两个无限循环动画与 `.bar`/`.bar-tip` 纳入降级。

### Internals
- **`CODE-REVIEW-V2-BACKLOG.md`**:审查 v2 确认但未修的 12 项 P2 经二次实测核实(2 次 host 编译、1 次完整 shell 测试套件运行)后分 A/B/C/D 四档排期;实测修正了多处初判(DPID-1 范围收窄、XC-1 的 c/d 护栏在 tag push 下定义上恒败、shell 测试 16 失败中 10 条是容器缺 `/system/bin/sh`、runner 静默吞掉 13 条 exit 1 失败、tools/build.sh 缺 3 个 .c 补齐后 sched_test 全 PASS)。

验证:`node --check` ×2 全过;`backdrop-filter` 计数 8、预览 mock 残留 0;HTMLParser 与上版基线增量为 0;jsdom 109/109(含 v5.9.1 全量功能回归:7d/30d 切换、柱子气泡、明细表、纵轴刻度、批量全选、offload 四态、managedInterval)。真机回归点:暗色下卡片是否发虚(已做暗色补偿)、滚动帧率、首屏骨架→真实数据过渡、统计页占位→出图过渡。

---

## [5.9.1] - 2026-07-26

用户真机反馈的一批界面/逻辑问题修复,加上 v5.9.0 两个并发回归的收尾(经 6 维度审查 + 对抗性交叉验证确认,详见 CODE-REVIEW-V2-v5.9.1.md)。

### Fixed
- **统计页柱状图不显示**(`webroot/index.html`)。根因是 CSS 高度塌陷:`.bars` 是 `height:140px` + `align-items:flex-end` 的 flex 行,`.bar-col` 无定高 → 子元素 `height:X%` 按 Flexbox 规范对 indefinite 高度解析为 auto → 24 根柱全塌成 0px(轴与图例正常,只柱子消失)。`.bar-col` 补 `height:100%`;归一化基准从"rx/tx 各自 max"改为"堆叠总量 max + niceMax()"(原逻辑两柱纵向堆叠可达 200% 被 flex 静默压缩);非零极小值加 1.5% 下限。这是自 v5.7.0-rc11 引入以来的存量 bug,本机柱状图从未正确显示过。
- **24h/7d/30d 假页签**(`webroot/index.html`)。旧代码页签点击只切高亮、`renderBars` 硬编码 `range:'today'`、标题写死 → 三个页签渲染同一份今日数据。现引入 `statsRange` 状态,页签带 `data-range`,请求参数/标题/轴标签(自适应 `every=ceil(n/8)`)/明细表全部联动。后端 `/api/stats` 本就支持 `week/month`(daily 保留 90 天),纯前端修复。
- **设备改名后断开变回 MAC 名**(三层根因,`action_device_rename.go` + `hnc_helpers.c` + `server.go` + `index.html`)。① hnc_httpd 用 `MarshalIndent` 写 `device_names.json`(`"mac": "name"` 冒号后带空格),而 hotspotd 的 `hnc_lookup_manual_name` 是零空白容忍子串匹配 → 恒失配 → **手动名对 hotspotd 从来没生效过**,`hostname_src` 永远回落 mac/oui/cache。写者改 `json.Marshal` 紧凑格式,C 侧匹配器同步放宽空白容忍(双保险)。② 只改过名、无任何限速/黑名单规则的设备断开 90s 后被 hotspotd 从 `devices.json` 剔除 → 从 `/api/devices` 彻底消失;`buildDevicesPayload` 现在也为 `device_names.json` 的 MAC 追加离线虚行,并补 `last_seen`(取 `last_seen_persist`)。③ 前端 `fetchDevices` 建模补 `hostname_src`/`last_seen`/`vendor`(此前丢失致"自定义"标签永不渲染、"清除自定义"按钮永不出现、`deviceIsRecent` 恒 false 使默认"近 7 天活跃"过滤等价于"只看在线")。新增 C 测试用例覆盖 pretty-JSON/异常空白/非字符串 value(此前用例全用紧凑 JSON,是"单测全绿真机全挂"的盲区)。
- **模板批量"全选"点不动**(`webroot/index.html`)。`batchSelectAll` 用 `$('.device-card')`(返回单个 Element)而非 `$$`,`.forEach` 抛 TypeError 被委托链静默吞掉。改 `$$`,并给全局点击委托加 try/catch 防单 handler 抛错吞链。
- **P1 回归 tc_action_lock 续租/释放不验属主**(`bin/tc_manager.sh` + `bin/watchdog.sh`)。v5.9.0 新增的续租只判目录存在即覆写 owner、unlock 无条件 `rm -rf` → 锁被陈旧回收(活着但 90s 未续租的 hung 场景)交给新持有者后,老 restore 醒来偷回/删掉他人的锁,重新制造"两个 TC 写者并发"。现在两者都校验 owner 第 1 字段 == 自身 PID;restore 循环发现锁易主立即 `return 12`(复用 busy 约定);watchdog 对 rc=12 特判为良性竞争不计入 tc_repair 熔断;陈旧回收 `rm -rf`+`mkdir` 改 mv 原子抢占。
- **P1 回归 consumeTokenRevokeRequests 无互斥**(`daemon/hnc_httpd/server.go`)。middleware 每请求都调,并发 goroutine 的 `Remove(.working)` 会删掉另一个刚 rename 出、尚未 ReadFile 的 `.working` → 该批撤销永久丢失。加 `revokeMu`:无锁快路径(两次 stat 均 ENOENT 即返,每请求零成本不变)→ 有活儿才取锁并重新 stat 处理。
- **"清理离线设备"误删有规则设备**(`bin/cleanup_offline_devices.sh`)。`device_has_rule` 匹配的字段名 `limit_down/limit_up` 在 rules.json 里根本不存在(实际是 `down_mbps/up_mbps`)→ 旧正则恒不匹配 → 把有限速规则的设备当无规则一并清掉,与脚本 `kept_with_rules` 承诺相反。
- **json_set.sh name_get 空白容忍**:legacy grep 遇 pretty JSON 的 `"mac": "name"` 恒失配(与上述改名 bug 同族),加 `[[:space:]]*` 与 stats_rollup.sh 约定对齐。

### Added
- **图表增强**(`webroot/index.html`)。纵轴刻度线 + 字节标签;点击柱子弹该时段数值气泡(时段·↓·↑·Σ,带 title 兜底);图卡下方可折叠"流量明细表"(时段|下行|上行|合计|占比条,只列有流量的桶,随 range 变),数据复用 renderBars 已取 buckets 不发新请求。
- **统计页 60s 自动刷新**:此前进页后图完全冻住,须切走再切回才更新;空数据文案"每 5 分钟采样一次"(实际 30s/300s)改为不写死数字。
- **/api/config 暴露 stats_shadow_enabled**(`api_v5.go` + 前端)。统计来源下拉框的"新统计 Shadow"此前选中会得到全 0 空图且无解释(该灰度装机默认从未启用);现据此字段禁用该选项并说明。

### Changed
- **硬件 offload 警告重构**(`webroot/index.html` + `api_v5.go`)。此前是 localStorage 显示偏好开关且默认关 —— 即使后端检测到 BPF 正在旁路 tc 限速也永不弹。改为设置页只读状态行(ACTIVE/IDLE/NOMAP/PENDING 四态)+ 横幅仅实测 `active` 时显示 + dismiss 记录 detail(IDLE→ACTIVE 可重弹)+ 60s 轮询;横幅文案从无关的 Wi-Fi burst 重写为 BPF 旁路 tc 的实际后果与补救(不加"一键关闭"按钮,后端无该动作通道)。offload active 判定从子串 contains 收紧为整词相等(消 runBin 错误串假阳性)。
- **后台轮询接入可见性暂停**(`webroot/index.html`)。新增 `managedInterval`(隐藏暂停、回前台补 tick),接入 alert/candidate/apps/新鲜度/统计/offload 六个轮询;DPI setTimeout 链加 `document.hidden` 守卫 —— 此前切后台每 tick 仍是 root shell fork,持续耗电。`switchPage` 加空值兜底(180ms 转场窗口连点抛 TypeError)。
- **设备过滤卡与全局操作卡间距**:实测 0px(两侧都无对向 margin),`.device-filter-bar` 补 `margin-bottom:12px`。

### Internals
- CODE-REVIEW-V2-v5.9.1.md:6 维度并行审查 + 对抗性交叉验证的完整报告(确认 21 项、P3 11 项、误报否决 2 项)。P2/P3 未修项列入下轮排期。
- ARCHITECTURE.md 键名勘误(虚行合并源实际是 `rules.json.devices` 非 `device_rules`)。

验证:2 个内联 script 块 node --check 全过;HTML 标签配平(与 HEAD 基线逐条一致);jsdom 全页 77/77;go vet + android/arm64 交叉编译(httpd);hnc_helpers.c clang -fsyntax-only;C 测试 55/55(含新增 3 条);test/run_all.sh 相比基线减少 2 个失败;version_consistency_check + ci_preflight 双 exit 0。C/Go 改动随 CI 重编 hotspotd + hnc_httpd。**真机回归清单**:三页签各自出图且标题/轴/明细表联动、点柱出气泡、改名后断开 90s+ 名字保持且"自定义"标签常驻、模板批量全选→应用模板、offload 状态行四态、间距 12px、后台挂起时定时器暂停、清理离线设备不误删限速设备。

---

## [5.9.0] - 2026-07-26

架构审查(仓库根 `CODE-ARCHITECTURE-REVIEW-v5.8.9.md`)选定范围的"止血包+深度修复",共 13 项,跨 shell/Go/C/CI。7 个独立 commit,各自可 revert。

### Security
- **remote_tokens.json 单写者化**(`daemon/hnc_httpd/tokens.go`/`server.go`/`middleware.go`/`main.go`/`action_v5.go`/`pair.go` + `bin/json_set.sh`)。撤销 token 不再由 shell 直改文件 + Go 双向 merge/dirty 集合缝合(该逻辑历经 3 轮补丁,注释自认需要 flock,撤销与 UpdateLastSeen 并发仍有复活已撤销 token 的窗口):Go `TokensStore` 新增 `Revoke`/`RevokeAll` 成为唯一运行期写者;`json_set.sh token_revoke(_all)` 改追加 `run/token_revoke.request`(CLI 接口/退出码不变),httpd 启动时 + 每请求鉴权前 + pruneLoop 60s 兜底三处消费,**撤销对下一个请求即刻生效(零延迟窗口)**;`saveAtomicLocked` 删双向 merge 与 dirty(约 80 行),保留 tmp+chmod600+rename 与防御性 reload(容忍 json_doctor 整文件恢复)。`/api/action pair_revoke` 与 logout 也统一收敛到 `Revoke`,不再绕 shell。单测(test_tokens.sh / bridge 回归)同步改写为单写者不变量断言。

### Fixed
- **hotspotd 上游探测挪出 sched.lock + 超时**(`daemon/hotspotd/scheduler.c`/`upstream.c`)。worker 此前持锁调无超时 `popen("ip route get …")`,`ip` 被 ROM 挂起时主线程 IPC(OFFLOAD_NOTIFY_LIMIT/STATUS)抢同一把锁 → **整个 hotspotd(设备发现/devices.json/全部 IPC)永久冻死**。`refresh_primary_upstream_locked` 拆为锁外 `probe_primary_upstream` + 锁内 `apply_primary_upstream_locked`,init/init-rebuild/worker/notify 四个调用点统一;Tier1 换 500ms 超时实现。顺手把 worker 统计字段(last_refresh_ts/count/started)读写全部收进锁内,消除 C11 data race。
- **新公共 `hnc_run_cmd_timeout`**(`daemon/hotspotd/hnc_helpers.{c,h}`)。fork+execvp+O_NONBLOCK+select 截止循环+超时 SIGKILL+EINTR-safe waitpid(骨架取自 try_ns_dhcp_resolve,该函数本体因 test_call_chain 注入机制不动)。接入 upstream Tier1(500ms)与 `update_traffic_stats`(3s 超时 + 32KB 截断保护)——iptables 卡内核不再拖死主循环。host 行为测试:捕获/超时击杀/截断/exec 失败全过。
- **offload 空 map 不再静默"成功"**(`daemon/hotspotd/offload/adapter.{h,c}`/`adapter_bpf.c` + `scheduler.c`)。disable/restore_global 在 touched==0 && errs==0(冷启 limit_map 未填充)时返回新错误码 `OFFLOAD_EEMPTY`;调度器置重试标记,worker 以 5s 短周期重探至多 6 次后回落 60s——消除"假禁用后被限速流量走 offload 旁路最长 60s"的窗口;IPC 强制命令对 EEMPTY 回 `OK:EMPTY`(前缀保持 OK,契约不破坏,仓库内无解析者)。
- **tc_action_lock 假陈旧强拆**(`bin/tc_manager.sh`)。强拆前先 kill -0 验尸,三态判定:持有者活且租约(90s)内只返回 busy;活但不续租(hung/PID 复用)按租约上限回收;死持有者维持原 25s 回收。restore_rules 每设备/黑名单段前调新增的 `tc_action_lock_renew` 续租——修"restore 超 25s 被并发 set_limit 强拆 → 两个 TC 写者并发改树"的竞态。每条 busy 路径保留 `TC_ACTION_BUSY=1` stdout 契约。
- **gate/mac 锁嵌套自阻塞**(`bin/hnc_lock.sh` + `bin/tc_manager.sh`)。restore 持 gate 锁期间 fork 的 `iptables_manager.sh mark/blacklist_add` 要抢 mac_lock,而 mac_lock 见 gate 目录必等满 5s 退 11 → **每台设备白等 5 秒且 MARK/CONNMARK 规则静默缺装**。仿 `HNC_JSON_OUTER_LOCK_HELD` 先例加 gate 传递:restore 分发 `export HNC_GATE_HELD=$$`,mac_lock 校验其与 gate/pid 一致才豁免门禁等待(per-MAC 锁照常取,防冒领)。同时 mark/blacklist_add 返回值不再被丢弃:失败计数 + log_error,黑名单恢复从子 shell 管道 while 改 for(计数可传出),失败数>0 时 restore rc=1(不中断循环)。test_locks.sh 新增两用例。
- **service.sh 绕锁改 rules.json**(`service.sh`)。auth_required 迁移从裸 `sed -i` 改为 `HNC=$HNC_DIR sh json_set.sh top auth_required true`(bool 自动推断),与全部写者共用 json.lock,消除与并发 JSON 写者的 lost-update 窗口。
- **dpid 规则目录缓存两段式**(`src/dpid/output/rule.go`)。dpi_rules.d 加载此前"先全量 ReadFile+Unmarshal 所有子集再查缓存"(每个 DNS/TLS/Flow 包事件一次、且在 Writer 全局锁内)——缓存只省编译不省 I/O。现 Pass1 纯 stat 聚合缓存键 → 命中零读盘解析 → Pass2 仅 miss 时读+解析。oversized 文件 size 仍计入缓存键、内容仍跳过;legacy fallback 判据仍在解析后;`external-d:` 前缀守卫保留。
- **self_attrib JSONL 无限增长**(`src/dpid/output/self_attrib.go`/`history.go`)。新增包级 `trimDailyFiles(dir,prefix,suffix,retain,now,utc)`(utc 参数显式区分日期戳基准:stats.* 按 UTC 命名、self_attrib.* 按本地时区命名,混用会在时区边界日漏删/早删);`HistorySampler.trimOldFiles` 改薄封装;self_attrib 采样循环按日切换保留 7 天,禁用状态也照常清理——此前该 JSONL **无任何 retention**,开启 self-capture 后每天数十 MB 直至吃满 /data。新增 `trim_test.go`。
- **httpd `/api/self_attrib` 尾读环形化**(`daemon/hnc_httpd/api_self.go`)。全文件读进 []string 再切尾 → 容量=limit 的环形缓冲,内存上界从整个文件降为 limit×行长;total/shown 语义不变。

### Changed
- **httpd stateMu 拆锁**(`daemon/hnc_httpd/server.go`/`action.go`)。RWMutex 改 `actionMu`(Mutex)仅串行化 /api/action 写链;`buildDevicesPayload` 去 RLock——读一致性由各 JSON 的 tmp+rename 原子发布保证,外部写者(hotspotd/watchdog)本就不共享此锁,旧 RLock 从未提供真正的读一致性,只会让一次慢 action(cleanup.sh 最长 60s)冻住全部读端点。现在慢操作期间 UI 仍可读。
- **LSM loader 死代码修复+防腐**(`daemon/hotspotd/lsm/hnc_lsm_loader.c` + `build.sh`)。init 错误路径统一 goto fail(修 6 条路径的 target_limit_map_fd 永久泄漏);pthread_create 失败不再置 ACTIVE(consumer 线程没起 = guard 完全不工作却报 active);rb_should_stop 改 `_Atomic int`;build.sh 加 `-fsyntax-only` 门禁(loader 仍不链接,防将来启用时踩雷)。

### Internals
- **build.yml 增加 workflow_dispatch 一键发版入口**。Actions 页 Run workflow 填 `release_tag`(如 v5.9.0)→ 构建后在同一个 run 内创建 tag + GitHub Release 并挂 zip。四重护栏:tag 格式(与两护栏脚本同正则)、必须等于 module.prop 的 version、仅限 main、tag 不得已存在。背景:机器人 git 凭证只能推分支不能推 tag,且 GITHUB_TOKEN 建的 tag 不触发其他 workflow,故 tag+release 必须在构建 run 内完成。原 tag push 发版路径不变;留空 release_tag = 只构建(原行为)。
- **build.yml 增加 `pull_request` 触发器**。此前只在 push main / tag / 手动时构建,PR 上零 check —— C 层交叉编译等"只能靠 CI 验证"的环节要等合并 main 后才暴露问题。现在 PR 即跑全量构建+打包(Release 步骤有 tags 条件门,PR 运行不发版)。
- **CI/版本护栏**(`.github/workflows/build.yml` + `bin/version_consistency_check.sh` + `bin/ci_preflight.sh`)。两处版本正则统一为同一表达式(可选 `-rcN(.N){0,3}` 与可选 `-hotfix/-hf` 后缀;此前一边强制 -hotfix、一边强制 -rc+-hf,互相矛盾等于没有护栏,v5.8.9-portal 手工发布正是从缝里穿过),格式不符从 warn 升级 **fail**;ci_preflight 对"源码树缺 CI 构建产物 bin/hnc_dpid"降为 warn(与 hnc_httpd 同型)后,build.yml 删除 Source preflight 的 `continue-on-error`;新增 `go vet ./...` + `go test ./...` step(daemon/hnc_httpd 与 src/dpid,此前 CI 完全没有 Go 检查)。
- tools/sched_test.c 断言接纳 EEMPTY(非 CI,顺手保正确)。

验证:`sh -n`(全部改动脚本)+ `sh test/run_all.sh`(失败集与改动前基线完全一致,新增 gate 传递/marker 语义用例全过);`go vet` + `go test` + android/arm64 交叉编译(两个 module 全绿);hotspotd C host `clang -fsyntax-only` 全过 + `hnc_run_cmd_timeout` host 行为测试全过;lsm loader 以 libbpf submodule 头通过语法检查;`version_consistency_check` + `ci_preflight` 双 exit 0(含反向测试:改坏版本号确认 fail)。C 层 arm64 真实链接以 CI NDK 构建为准。**真机回归清单**:① 反复 WiFi↔4G↔VPN 切换 + 并发点限速,确认 hotspotd 不冻(OFFLOAD_STATUS 始终秒回);② 冷启热点下发限速,日志应见 `map empty → EEMPTY` 与 ≤10s 内 offload 真正关闭;③ 多设备重启 restore,日志无 mac_lock 5s 超时、无 TC_ACTION 强拆;④ 撤销远程 token 后被撤销浏览器下一个请求即 401(httpd 停机期间 CLI 撤销 → 重启后生效);⑤ 开 self-capture 跑数日,run/ 下 self_attrib.*.jsonl ≤8 个。

---

## [5.8.8] - 2026-05-25

审查报告剩余真问题一次性收尾(8 项,跨 Go/C/shell)。误报项(IPv6 自归因 key、热路径 os.Stat、IPv6 分片越界、hnc_json.c malloc、WebUI XSS)经核实不改。

### Security
- **SSE `/api/events` 加并发连接上限**(`daemon/hnc_httpd/api_events.go`)。已鉴权(或 cookie 被盗)客户端此前可开任意多个 EventSource,每个占一个 goroutine + 1.5s ticker 放大 CPU/内存。新增包级原子计数 + `maxSSEConns=64`,超限返回 503 + `Retry-After`。
- **ip/mac 进 tc/iptables 前加白名单校验**(`bin/apply_device_rule.sh`)。新增 `valid_mac`/`valid_ipv4`:MAC(来自 /api/action 的外部输入)在分发前强制 `aa:bb:cc:dd:ee:ff` 格式,非法即拒;`get_ip` 只回合法四段 IPv4。**注:原拼接处均带引号、无 eval,本非命令注入**,此为防御纵深 + 挡畸形值。
- **service.sh 弱熵兜底改内核 CSPRNG / 失败 fail-closed**(`service.sh`)。`/dev/urandom` 不可读时不再退到 `date+$$+RANDOM`(mksh RANDOM 仅 15bit,可暴力构造 `X-HNC-Local-Admin`);改用 `/proc/sys/kernel/random/uuid`(get_random_bytes)拼 64 hex,仍失败则**放弃生成**——middleware 对 loopback 写接口本就 fail-closed,宁可退回 cookie 鉴权也不下发弱 secret。

### Fixed
- **dpid 单应用 SNI 满 8 个改 LRU**(`src/dpid/output/self_attrib.go`)。`snisByUID` 从 `map[string]struct{}` 改为 `map[string]int64`(last-seen ts),满 `MaxSNIsPerApp=8` 时驱逐最旧而非"丢弃此后所有新 SNI"——后者会让应用 SNI 集合到 8 后永久冻结、长期失真。复用 `state.go` 的有界 LRU helper。
- **mdns DNS 压缩指针加后向校验**(`daemon/hotspotd/mdns_resolve.c`)。`decode_dns_name` 此前只数跳转次数;现要求压缩指针必须指向当前位置**之前**(`ptr < cur`),禁前向引用/自环,把解析耗时封顶在 O(pktlen),构造包无法放大。
- **scheduler 改增长读,不再受 ftell 失败截断**(`daemon/hotspotd/scheduler.c`)。`ftell` 返回 -1 时旧码回落固定 65536 → `fread` 截断 >64KB 的 rules.json(正是 rc39 要修的截断,只在 ftell 失败路径复发)。改为不信任 ftell 的增长缓冲循环,whole-file 读全。
- **iptables `ipt_del_all` 加轮次上限**(`bin/iptables_manager.sh`)。`while $cmd -D; do :; done` 在 `-D` 恒"成功"的异常情形理论可死循环;加 100 轮上限。
- **cleanup 删 root qdisc 加归属检查**(`bin/cleanup.sh`)。卸载时此前无条件 `tc qdisc del dev $IFACE root`,ColorOS 上可能误删系统/别的模块的 root qdisc;改为仅在 HNC 归属标记 `run/tc_root_owned_$IFACE` 存在时才删(与 `tc_manager.sh` 的 `cleanup_tc` 一致)。ingress/ifb0 是 HNC 自建构件,照常清理。

验证:go vet + go test + android/arm64 交叉编译(hnc_httpd + dpid);mdns/scheduler host 编译/`-fsyntax-only`;改过的 shell `sh -n` + IP/MAC 校验逻辑冒烟。C 改动随 v5.8.3 起的 CI 源码构建进包。

---

## [5.8.7] - 2026-05-25

### Fixed
- **修 hotspotd 链接报 glibc undefined symbol + 拆掉 LSM guard 的 libelf/libz 依赖**(`daemon/hotspotd/build.sh` + `lsm/hnc_lsm_stub.c` 新增 + `third_party_build/build_libs.sh` + `.gitignore` + 移除 glibc 预编译库)。v5.8.6 让 libbpf 编全后,链接 hotspotd 报 `__errno_location` / `__assert_fail` / `__fxstat` / `__ctype_b_loc` / `dcgettext` 等 undefined —— **这些是 glibc 符号**:v5.8.5 从 JiaHuann 取的 `libelf.a`/`libz.a` 实为 **glibc(普通 Linux aarch64)版,不是 Android/bionic 版**(`compat_stubs.c` 注释显示原构建用的是 Termux 的 libelf-static 0.193)。
  - **根因隔离**:审计发现 libbpf 的重型 object-loading API(`bpf_object__*`/`ring_buffer__*`,需 libelf+libz)**只被可选的 LSM guard `hnc_lsm_loader.c` 使用**;实际发布的 BPF tether offload(`adapter_bpf.c`)只用 libbpf 的 `bpf()` syscall 包装(`bpf_map_*`/`bpf_obj_get`,在 `bpf.c`,**不需要 libelf/libz**)。而 LSM guard 本就**可选、非致命,其 BPF object 从未随模块 zip 发布**(每个发行版里它都是 dormant)。
  - **修法**:新增 `lsm/hnc_lsm_stub.c`(按 `hnc_lsm_loader.h` 实现全部 5 个接口为 DISABLED no-op,走头文件文档化的 graceful 降级路径),`build.sh` 改编 stub(替下 `hnc_lsm_loader.c`+`compat_stubs.c`)并从链接里去掉 `libelf.a`/`libz.a`。链接器因此不再拉入需要 libelf/libz 的 `libbpf.c`/`elf.c`/`btf.c` → 彻底消除该依赖。`build_libs.sh` 的 libelf/libz `.a` 复制改为可选;移除 v5.8.5 误加的 glibc `.a` 及其 `.gitignore` 例外。
  - **验证**:host clang 全量编译 13 个 hotspotd 构建源(0 失败)+ `nm` 对象级符号闭合检查 —— 确认全部 `.o` 无任何未定义的 libelf 重符号(`bpf_object__`/`ring_buffer__`/`btf__`),stub 满足 `scheduler.c` 的全部 5 个 `hnc_lsm_*` 调用。真实 arm64 链接在 GitHub Actions 验证。
  - **影响**:offload(实际在用的 BPF 功能)不受影响;LSM 限速保卫(本就 dormant)暂时禁用,WebUI/状态里显示 `lsm:disabled`。将来拿到真正的 bionic `libelf.a`/`libz.a`(如 Termux libelf-static)即可把 `build.sh` 换回 `hnc_lsm_loader.c` 重新启用。

---

## [5.8.6] - 2026-05-25

### Fixed
- **修 libbpf 在 NDK 下的 `__poll_t` 编译错误 + 残缺 libbpf.a 被静默放行**(`third_party_build/build_libs.sh`)。v5.8.5 让 CI 找到了 libelf.a/libz.a,但 hotspotd 构建仍失败:NDK r27c 的 sanitized UAPI `<linux/eventpoll.h>` 把 `EPOLLIN`/`EPOLLOUT` 定义成 `(__poll_t)0xN`,而 NDK 的 `<linux/types.h>` 剥掉了 `__poll_t` 的 typedef → `libbpf.c`、`ringbuf.c` 编译报 `use of undeclared identifier '__poll_t'`。
  - 给 libbpf 的 CFLAGS 补 `-D__poll_t=unsigned`(`__poll_t` 仅经 `EPOLL*` 宏间接使用,定义为 `unsigned` 即合法;NDK 编 libbpf 的标准修法)。本地以最小复现验证该 define 解决该 cast、且 `libbpf.c`/`ringbuf.c`/`bpf.c` host 编译无回归。
  - **根因放大器**:`build_libs.sh` 原本只检查 `OBJ_COUNT>=15`、**容忍少数文件编译失败** → 产出缺 `libbpf.c`/`ringbuf.c` 的残缺 `libbpf.a` → 真正错误被推迟到链接 hotspotd 时一堆 `undefined symbol`(`libbpf_set_print`/`bpf_object__*`/`ring_buffer__*`,全在那两个文件里),极难定位。改为**任一 libbpf 源文件编译失败即 FATAL**,在编译阶段就暴露真实 C 错误(`linker.c` 仍有意 SKIP、不计失败)。
  - 说明:这是 v5.8.3"CI 从源码编 hotspotd"落地路上的两个构建坑(v5.8.5 补库 → v5.8.6 修编译)。真实 arm64 构建在 GitHub Actions 验证。

---

## [5.8.5] - 2026-05-25

### Fixed
- **修 CI hotspotd 构建:补回缺失的预编译 `libelf.a` / `libz.a`**(`third_party_prebuilt/` + `.gitignore`)。v5.8.4 合并 main 后 CI 的 hotspotd 构建步骤在全新 checkout 上失败:`cp: cannot stat '.../third_party_prebuilt/libelf/libelf.a'`。根因:`.gitignore` 的 `*.a` 通配把这两个 hotspotd 链接必需的 Android arm64 预编译静态库挡在 git 之外——它们本地存在(原作者构建时有)、但从没被跟踪,fresh checkout(本地构建机、CI)都拿不到。`build_libs.sh` 复制它们时即失败。
  - 从来源 `JiaHuann/libbpf-bootstrap-android`(BSD-3,与已入库的 libelf/libz 头同源)取 arm64 `libelf.a`(272K)/`libz.a`(142K),`git add -f` 入库,并加 `.gitignore` 例外 `!third_party_prebuilt/**/*.a`,从此随仓库分发。
  - 已校验:两库均为 AArch64 归档,符号齐备(libelf 有 `elf_begin`/`gelf_getehdr`/`elf_getdata`,libz 有 `inflate`/`uncompress`/`zlibVersion`);zlib 头(1.3.2)与库(1.2.10)大版本一致、ABI 兼容。`third_party_prebuilt/` 不随模块 zip 发布(仅构建期)。
  - 同时审计了 `build.sh`/`build_libs.sh` 引用的全部文件(SRCS、lsm/vmlinux.h、libbpf submodule、头文件),确认其余均已入库,不会再缺。

---

## [5.8.4] - 2026-05-25

### Fixed
- **P2-1 hotspotd `write_json` 不查写错误**(`daemon/hotspotd/hotspotd.c`)。写 `devices.json` 时此前 `fflush(f); fclose(f);` 后直接 `rename` 上位,**两者返回值都不查**——磁盘满 / 文件系统错误时上面的 `fprintf` 会静默失败,然后把一个半截坏 JSON(如 `{"aa:bb:..":{ ip:"1.2.`)rename 成 `devices.json`,污染所有下游(WebUI / `apply_device_rule` / `restore_rules` / `tc_manager` 抽 IP),严重时整条 watchdog 链 stall。改为 rename 前 `int write_failed = (fflush(f)!=0) || ferror(f);`,出错就 `unlink` 临时文件并 `return`,**保留上一版可用的 `devices.json`**。

### Internals
- **删除 `src/hotspotd/hotspotd.c` 死副本**。它是 `daemon/hotspotd/hotspotd.c` 的陈旧重复(无配套源码、编不了、`src/` 不随包、无任何引用),且正是这种"两份分叉、修一份漏一份"导致 P2-1 的修复(rc30.13.1)早已存在于 `src/` 副本却从没进过 CI 实际编译的 `daemon/` 版。删掉防止再次分叉。
  - 说明:本修复在 hotspotd 里,得益于 v5.8.3 让 CI 真正从源码重编 hotspotd,这次改动合并 main 后即可进包(此前改 `daemon/hotspotd/*.c` 也不会进包)。host clang `-fsyntax-only` 通过;真实 arm64 构建在 GitHub Actions 验证。

---

## [5.8.3] - 2026-05-25

根治"陈旧 C 二进制"问题:让 CI 真正从源码重编 hotspotd,而不是发陈旧预编译 + 靠护栏提醒。

### Internals
- **libbpf 收为 git submodule + CI 从源码重编 hotspotd**(`.gitmodules` + `third_party/libbpf@v1.4.7` + `.github/workflows/build.yml` + `daemon/hotspotd/build.sh` + `.gitignore`)。此前 `bin/hotspotd`/`bin/hnc_ipc`/`bin/mdns_resolve` 是提交进 git 的预编译、CI 从不重编(因 libbpf 未 vendoring),导致 rc39(`scheduler.c` 16KB→动态读)、rc43(offload 换网重探)等 C 修复**只在源码、从未进包**。
  - libbpf 以 git submodule 形式定在 **v1.4.7**;CI checkout 改 `submodules: recursive`;新增 "Build hotspotd + hnc_ipc + mdns_resolve (C)" 步骤跑 `build.sh`(自动编 `libbpf.a` + hotspotd + hnc_ipc + mdns_resolve + BPF LSM object),**每次 CI 重编**。
  - `mdns_resolve`(自包含、之前同样是无构建脚本的 ad-hoc 预编译)纳入 `build.sh` 一并重编。
  - 这三个二进制 + `hnc_dpid_supervisor` 从 git **取消跟踪并加进 `.gitignore`**(与 `hnc_dpid`/`hnc_watchdog` 同款"CI 产物不入库"),陈旧预编译再不可能。
  - **移除** v5.8.1 加的预编译 C 新鲜度护栏(`bin/.hotspotd_src.sha256` + CI guard 步骤)—— 既然 CI 直接重编,护栏已无意义。
  - `hnc_ndpi_probe` 源码不在本仓库,仍是唯一保留的提交预编译(无法 CI 重编)。
  - zip 打包排除 `third_party/`(submodule,仅构建期)与 `bpf/`(LSM object,暂不随包发布以保持现有"LSM object 缺省即跳过"行为,待真机验证后再开)。
  - 验证:本环境无 Android NDK(`dl.google.com` 被网络策略封),无法本地产出 arm64 二进制;改用 host clang 冒烟:libbpf v1.4.7 源码编译通过、全部 13 个 hotspotd 构建源对 v1.4.7 头文件 `-fsyntax-only` 通过、`mdns_resolve.c`/`hnc_ipc.c` 独立编译通过。**真实 arm64 构建在 GitHub Actions(其 runner 网络放开、用 setup-ndk 下 NDK)首次跑 main 时验证。**

---

## [5.8.2] - 2026-05-25

审查报告第二批落地:Go 写端点防御纵深 + dpid map 内存泄漏。两项均为纯 Go,CI 重编 hnc_httpd / hnc_dpid。

### Security
- **P2-2 写端点统一 mutating 防护**(`daemon/hnc_httpd/middleware.go` + `server.go` + `api_self.go` + `web/app.js`)。`/api/self/toggle`、`/api/self/auto_expand/toggle`、`/api/self/auto_promote/toggle`、`/api/export` 这些状态变更 POST 此前不走 `/api/action` 那套校验:无 `X-HNC-CSRF` header、不校验 `Content-Type`、用裸 `json.NewDecoder(r.Body)` **无 `MaxBytesReader`**(已鉴权/cookie 被盗的客户端可喂超大 body 撑内存)。
  - 新增 `requireMutation` 包装器(POST + `application/json` + `X-HNC-CSRF: 1` + 16KB body 上限),在路由注册处包住上述 4 个端点,与 `/api/action` 同款防护。
  - 把这 4 个路径加进 `isWritePath` —— 之前它们漏在外面,导致 loopback 本机管理员 secret 缺失时的分级兜底把状态变更端点当普通路径放行,现在正确 fail-closed。
  - 前端配套:远程 `web/app.js` 的 `toggleSelf` / export 调用之前只发 `Content-Type` 没发 `X-HNC-CSRF`,补上(否则新校验会挡掉远程 UI)。本地 `webroot/index.html` 的 `apiPostJSON`(fetch 与 ksu.exec 桥接两条路径)早已带齐两个 header,无需改。
  - 顺带:`api_self.go` 读 self_attrib 的 `bufio.Scanner` 单行缓冲 16MB → 1MB(对该 JSONL 远超所需)。
  - 说明:CSRF 本就被 `SameSite=Strict` cookie 兜住(跨站 fetch 带不上 cookie、自定义 header 触发我们不放行的 CORS preflight),故非可被外站利用的 CSRF;真正实打实的是 body 无上限的 OOM 面,本版一并堵死,并补齐防御纵深防回归。

### Fixed
- **P2-3 dpid 单客户端 IP map 无界增长**(`src/dpid/output/state.go`)。`clientAgg.RemoteIPs` 与 `ClientIPs`(`map[string]int64`,IP→时间戳)此前每见一个新 IP 就写、永不清理、无上限 —— 一个活跃客户端访问海量远端 IP(或源 IP churn/伪造)会让单 client 的该 map 无限涨,长跑内存泄漏(对比 `globalDNS`/`globalSNI` 早有 `maxGlobalNames=256` 上限)。新增 `touchIP`/`evictOldestIP` 有界写入 helper(满 `maxIPsPerClient=256` 时按 last-seen LRU 驱逐最旧),替换全部 5 处写入点(3× RemoteIPs + 2× ClientIPs)。`go vet` + `go test ./output/...` + android/arm64 交叉编译通过。

---

## [5.8.1] - 2026-05-25

针对全面审查报告的首批落地修复。重点是治"假修复发布"——近期 C/supervisor 改动只在源码、从未编进发布包。

### Fixed
- **dpid 抓包加 panic 兜底**(`src/dpid/capture/rawsocket.go`)。`Handle.Run` 的每包处理(解析 + `onEvent` 回调)此前无 `recover`,单个畸形/恶意包触发的 panic 会崩掉抓包 goroutine、进而拖垮整个 dpid。现把每包处理包进带 `recover` 的闭包:计数(新增 `stats.panics` / `Stats.Panics`)、限流打印(首次 + 每 1000 次)、继续读下一个包 → 抗畸形/恶意输入,单包不再致命。含 dpid(Go)改动,CI 会重编。`go vet` + android/arm64 交叉编译通过。

### Internals
- **CI 补编 `hnc_dpid_supervisor`**(`.github/workflows/build.yml`)。它是纯 Go(`src/dpid/cmd/dpid_supervisor`)、不依赖 libbpf,但 CI 此前只编 `./cmd/dpid` 与 `./cmd/hnc_watchdog`、**漏编了它** → 一直以陈旧的提交版预编译形式发布,rc38 的 netlink 防抖修复(及之后改动)从未到达用户。现按 `hnc_dpid` / `hnc_watchdog` 同款每次 CI 重编 + strip。
- **预编译 C 二进制新鲜度护栏**(`.github/workflows/build.yml` + `bin/.hotspotd_src.sha256`)。`bin/hotspotd` / `bin/hnc_ipc` / `bin/mdns_resolve` 依赖未 vendoring 的 libbpf,CI 无法重编,只能预编译入库——这正是 rc39 `scheduler.c`(16KB 定长→动态读)修复"号称修了却没进包"的根因。新增护栏:对 `daemon/hotspotd/**` 的 C 源码(排除 `test/`)算确定性指纹,与 `bin/.hotspotd_src.sha256` 比对,**源码改了却没重编 → CI 失败**并提示重编步骤,从此杜绝静默发布陈旧二进制。
  - [注意] **遗留债**:护栏基线设在当前(v5.8.1)源码,故从本版起防"未来"的假修复;但**存量 `bin/hotspotd` 仍是 rc30.12.20 的旧二进制**(早于 rc39/rc43),缺 `scheduler.c` 动态读、offload 换网重探等修复。需在装有 NDK+libbpf 的机器上**一次性重编 hotspotd 并刷新指纹**,本远程环境无该工具链、无法代劳。(注:rc39 截断 bug 的危害链"漏识别→BPF offload 不关→绕过 HTB"在 RMX5010 上因 BPF tether offload 实测不旁路 tc 而不触发,实际影响低于报告定级。)

---

## [5.8.0] - 2026-05-25

把开发期的 rc 系列收敛为一个干净的正式版。下方 `[Unreleased]` 保留各 rc 的逐条明细作为历史。

### Changed
- **统一版本号到 v5.8.0 正式版**(`module.prop` + `bin/version_consistency_check.sh`)。对外/模块版本从开发期 `v5.7.0-rc46` 收敛为正式版 **`v5.8.0`**(versionCode `570146` → `580000`,单调递增)。`version_consistency_check.sh` 第 21 行正则把 `-rc…` 后缀改为可选,新增接受无后缀的三段正式版 `^vX.Y.Z$` → 正式版不再误报 `[WARN]`(failures/warnings 均为 0)。dpid(`0.5.3-rc30.12.3…`)、hnc_watchdog(`0.1.0-rc30.1`)、hnc_launcher(`0.1.0-rc30.12.31`)各自的独立内部版本号**不变**(独立轨,CI/launcher build.sh 按前缀校验)。
- **关于页版本号改为读后端真实版本**(`webroot/index.html`)。此前「设置 → 关于」写死 `v5.2.0-rc1.21 · versionCode 520031` 与短号 `5.1.0`,且 JS 从不更新 → 长期显示 3+ 个小版本前的陈旧号。现给两个版本元素加 `id`(`about-version-desc`/`about-version-short`),在 `/api/live` 的 `applyLiveState` 回调里用 `backend_version` 动态填充——该字段由 `build.sh` 读 `module.prop` 的 `version` 经 `-X main.version` 注入二进制 → 以后版本变了关于页自动跟,不再陈旧。旧二进制(无 `backend_version` 或为 `dev`)保留静态 `v5.8.0 / 580000` 兜底;versionCode 因后端不暴露,存于 `data-vcode`(随版本纪律手动维护)。纯前端改动,无 Go/C 源码逻辑改动(但 `module.prop` 版本变化会在合并 main 时触发 CI 把新版本注入二进制)。

---

### [5.7.0-rc 历史开发阶段归档]

正在开发中,合并到 v5.7.0 时清空。

### Fixed (v5.7.0-rc46, 2026-05-25)
- **修流量统计页"一直不动" + 速率变假**(`bin/iptables_manager.sh` + `bin/stats_sample.sh`,**纯 shell 不用重编 CI**)。真机三轮诊断锁定的架构缺口。
  - **后端怎么计流量**:iptables `HNC_STATS` 链给每台在线设备各一对 `-s/-d RETURN` 规则,内核在其上累计字节;hotspotd 每 5s 读(`stats_all`)写 `devices.json`,`stats_sample.sh` 每 ~60s 读累计追加到 `stats_raw.jsonl`,前端按增量画图。**整套依赖那对 per-IP 计数规则存在。**
  - **根因(谁维护那对规则的缺口)**:① hotspotd **只读不写**(`hotspotd.c` 仅 `execlp stats_all`);② `mark_device` **只在限速时**才加规则;③ `ensure_stats`(唯一给未限速设备维护规则的)**只在 `device_detect.sh` 的 shell 扫描循环里**,而该循环在 hotspotd 模式下**从不运行**——`device_detect.sh` 起了 hotspotd 就 `return 0` 退出。于是 watchdog 的 `iptables_manager.sh init` 每次 `-F HNC_STATS`(清累计 + 删规则)后,**没人重建** → 计数冻结(统计页不动、`stats_all` 空 → hotspotd 写 `rx_bytes=0` 连带速率算 0)、HNC 累计远低于安卓 tether 实际值。
  - **现场铁证**:诊断时 `HNC_STATS` 链为空(仅表头),而几分钟前 `stats_all` 还有数据 → 链刚被 flush 且无人重建;`stats_daily` 历史有 GB 级真实数据(链路本身没坏)。
  - **修法两步**:① `init_chains` **不再 `-F HNC_STATS`** —— 链已存在只补 `FORWARD -j HNC_STATS` 跳转、保留累计与规则,watchdog 重建不再清零。② 新增 `iptables_manager.sh ensure_stats_online` 命令(读 `devices.json` 在线 IP,**在线缺规则就幂等 `-C`/`-A` 补、不删不重置累计;链里已离线的 IP 删掉防增长**;`devices.json` 解析不出在线 IP 时**只补不删**做护栏,防半写瞬间误清空),由 `stats_sample.sh` 每周期开头调一次 → hotspotd 模式下也有人维护规则、空链/新设备自愈。同时治好"统计不动"和"速率变 0"。
  - 纯 shell。`sh -n`(两个脚本)+ IP 提取/在线离线对齐逻辑冒烟(devices.json→在线集、`iptables -S`→现存集、离线判定)全过。版本 rc45 → rc46(570146)。

### Fixed (v5.7.0-rc45, 2026-05-25)
- **修上下行速率"假" + hero 与卡片对不上**(`daemon/hnc_httpd/server.go` + `main.go`)。真机反馈:设备页顶部 hero「上下行」长期 0.00,但某台设备卡片显示 0.85 MB/s,整体速率"发飘"。
  - **根因(代码缺陷,与设备无关)**:`/api/live`(喂 hero)与 `/api/devices`(喂卡片)各自独立调 `buildDevicesPayload`,**在请求里**用 `rx_bytes - lastSamples[mac]` 差分算速率,**算完又覆盖同一个 `s.lastSamples`**。前端两端点轮询时间错开 → 从快照 map 的角度看样本以 ~1.2s 间隔到达 → `dt` 常 <2 → 频繁走 dt<2 分支返回缓存值,一旦缓存残留 init 时的 0,hero 就长期 0 而卡片偶尔算出真值 → 两者对不上。
  - **改法**:抽出单一后台采样器 **`RateLoop`**(每 2s),读 `devices.json` 算每台 `rx_bps/tx_bps` 发布到新的 `s.rates` 快照;`buildDevicesPayload` 改成**只读** `s.rates`(拷一份不持锁遍历),不再在请求里计算、不再覆盖 `lastSamples`。`/api/devices` 与 `/api/live` 读**同一份** → hero 与卡片永远一致、`dt` 稳定。
  - **抗"掉零"**:`hotspotd` 最快 ~5s 才刷一次 `devices.json` 的字节数(`hotspotd.c` `g_last_stats_update<5 return`),若每 2s 硬差分会在字节没动的 tick 闪 0。故基线(`lastSamples[mac]`)**只在字节真变化时前移**、`ts` 记上次变化时刻 → `dt` 反映真实流量间隔;字节没动时沿用上次速率,连续 `rateIdleZeroSec`(10s)没增长才衰减归零。计数器复位(`full_restore -F HNC_STATS`)的负 delta 仍夹到 0。
  - **顺带澄清(流量统计页空白,本版未改)**:界面的 `source=旧统计` **不是出错回退** —— `legacy` 是默认数据源名(`index.html` `<option value="legacy">旧统计</option>`),`shadow` 才是 v5.2 迁移对比源。今日 0.00 GB + 空 24h 图是因为 `aggregateToday` 需今日同一 MAC ≥2 个累计样本,而 `stats_sample.sh` **只被 Go `hnc_watchdog` 在 `stateActive` 时每 30s 调一次**;是否进 `active` / 采样是否提前退出需真机 `su` 诊断后再精确修(已与用户约定 B 先修、A 先诊断)。
  - 含 `hnc_httpd`(Go)改动,**需 CI 重编**。`go vet ./...` + `go test ./...` + `android/arm64` 交叉编译全过。版本 rc44 → rc45(570145)。

### Added (v5.7.0-rc44, 2026-05-25)
- **远程 SPA 用 SSE 替代轮询**(`daemon/hnc_httpd/api_events.go` 新增 + `server.go` + `web/app.js`)。**仅远程**:本机 WebUI 是 `file://` + `window.ksu.exec(curl)`,exec 一次性回调撑不起 EventSource 长连接 → 本机继续轮询(其帧率问题 rc41 已治)。
  - **服务端 `/api/events`**:`text/event-stream` 长连接,每 ~1.5s `stat` `devices.json`,mtime 变化才推 `event: changed`(+ 20s `: hb` 心跳保活)。连上立即推一次让 SPA 拉最新。**关键坑已处理**:httpsSrv 配了 `WriteTimeout: 60s`,会把 SSE 长连接每 60s 掐断 → 用 `http.NewResponseController(w).SetWriteDeadline(time.Time{})` 清写超时(middleware 不包裹 w,可直达底层 conn)。退出靠 `r.Context().Done()`(客户端断开)。
  - **远程 SPA(app.js)**:`startRemoteSSE` 用 `EventSource('/api/events')`(同源带 auth cookie);收 `changed` → `remotePollOnce('force')`(复用既有刷新);`onopen` 停定时轮询(SSE 接管,空闲零拉取);`onerror` 回退轮询(EventSource 自动重连,重连 onopen 再停)。`remotePollOnce` 末尾在 SSE 在线时不再自排下次轮询。可见性/焦点切换同步开关 SSE 省电;`EventSource` 不支持则纯轮询。
  - 收益:远程访问从盲目 1Hz 轮询(每次 = 网络 fetch + 全量 buildDevicesPayload)变成"变了才拉",降 CPU/电耗;有变化近实时。
  - 含 `hnc_httpd`(Go,`app.js` 经 go:embed)改动,**需 CI 重编**。`go vet` + `android/arm64` 交叉编译 + `node --check`(app.js)全过。版本 rc43 → rc44(570144)。**至此用户选的 SLA / G3 / SSE 三项全部完成。**

### Fixed (v5.7.0-rc43, 2026-05-25)
- **审查报告 · G3 offload C**(`daemon/hotspotd/`。**仅当内核 BPF tether offload 真生效才相关** —— start-softap+手动 NAT 多半用不到;无法在此环境真机验证,改动保守)。
  - **P2-17 换网后限速窗口 60s → 瞬时**(`hotspotd.c:nl_open`/`nl_process`):netlink 订阅加 `RTMGRP_LINK`,iface 链路状态变化(WiFi↔4G 切换、VPN tun 上下线)立即 `hnc_scheduler_request_refresh()` 让调度器重探主上游。原来只靠 worker 的 60s 周期重探,换网瞬间限速对新上游最长失效 60s。`request_refresh` 非阻塞(仅 flag+signal)、有 `!initialized` 守卫(未启用 offload 时安全空操作)、netlink 循环已按类型过滤(不影响 NEIGH 设备发现);事件风暴被 worker 合并成一次重探。
  - **P2-15 disabled_set 溢出**(`offload/adapter_bpf.c`):`MAX_DISABLED_UPSTREAMS` 8→32。原来 >8 个上游同时被禁时第 9 个写进 BPF map 但本地集合丢记录 → `status()` 少报(真正的 disable/restore 都直接遍历 BPF map、不依赖本地集合,故仅显示瑕疵)。抬上限到 32(128B)实际消除溢出,比加 disable_global 兜底更简单、零递归风险。
  - **P2-16 暂缓**:`bpf_refresh_active` 的 `sleep(5)` 关停时不响应 → 关停最多慢 5s。`hnc_scheduler_shutdown` 先 join worker 再 shutdown adapter,要让 sleep 提前退出得加 adapter↔scheduler 的中断联动(改通用 vtable + 跨模块 abort),而本环境无法验证 offload,收益(≤5s 关停延迟、~8% 重启命中)不值这风险 → 留待将来真机确认 offload 生效后再议。
  - 含 `hotspotd`(C)改动,**需 CI 重编**。`adapter_bpf.c` + `hotspotd.c` 主机 `-fsyntax-only` 通过。版本 rc42 → rc43(570143)。

### Added (v5.7.0-rc42, 2026-05-25)
- **运行健康(SLA)面板 —— 从"修 bug 驱动"转"数据驱动维护"**(`daemon/hnc_httpd/api_sla.go` 新增 + `server.go` + `src/dpid/cmd/dpid/main.go` + `bin/watchdog.sh` + `webroot/index.html`)。之前 5 提案里唯一主动推荐项。
  - **只读 `/api/sla`**:聚合散落 `run/` 的**真实**累计计数 + 状态标记 → dpid 重启次数、近期崩溃环启动、dpid_guard 心跳年龄、watchdog 全量重建次数、tc 修复失败、上行失败、JSON 退回 legacy 次数、qos/uplink 降级标记。**诚实原则**(同 /api/metrics 的 instrumented:false 思路):没埋点的信号返回 `null`,前端显示「未统计」,绝不编造数字。
  - **新增 2 个持久 lifetime 计数**(原来缺、价值高、改动极小):`dpid.start_count`(dpid `main` 启动 +1,`bumpStartCount`,不像 crashflag 会被清)、`run/watchdog_full_restore.count`(watchdog `full_restore` +1 —— tc 树被整体重建几次是关键健康信号)。其余复用既有计数(`json_legacy_fallback.count`/`uplink_fail_count`/`tc_repair_fail_count`/`dpid.crashflag`/`dpid_guard.heartbeat`/降级 marker)。
  - **前端**:设置页新增「运行健康」卡片(`fetchSLA` 走 apiGet → /api/sla,进设置页 + 点首行刷新),展示上述计数,降级标记显示「正常 / 降级中: QoS+上行」。
  - 含 `hnc_httpd` + `dpid`(Go)改动,**需 CI 重编**。`go vet ./...` + `go test ./output/` + `android/arm64` 交叉编译 + `sh -n` + `node --check`(两段内联 JS)全过。版本 rc41 → rc42(570142)。

### Changed (v5.7.0-rc41, 2026-05-25)
- **WebUI 提帧 + 点击秒响应**(`webroot/index.html`,纯前端,**不需 CI 重编**)。真机反馈「点限速/延迟会卡一下、整体帧率不高」。读码定位为三层叠加,本版用低风险纯前端方案治其中两层(第 2 层"action 期间持全局锁"暂不动):
  - **乐观 UI(治点击卡顿)**:点击的卡顿根因之一是后端 shell 链路慢(apply 一次 fork 十几个进程、抢 tc_action_lock,几百 ms)。`updateCardInPlace` 本就会从 DEVICES 模型重建限速/延迟徽标——于是 apply-limit/clear-limit/apply-delay/clear-delay/toggle-sqm 改为:点击**先改模型 + 即时 `updateCardInPlace`**(秒显徽标/按钮),后端在后台跑,**成功**后台 `requestForceRefresh` 对账(真实值覆盖)、**失败**回滚快照 + 红 toast。不动 shell、不动锁。
  - **降 backdrop-filter blur(治帧率)**:全文 28 处玻璃模糊半径 60→18 / 40→16 / 32→14 / 28→14 / 24→12,`saturate(180~200%)→140%`(GPU 成本约随半径平方);并**停掉 `.bg-mesh` 的 `meshDrift` 漂移动画**——它让玻璃卡片背后内容每帧变化 → 强制所有 `backdrop-filter` 每帧重算模糊(空闲也掉帧)。静态背景后 blur 只在内容真变时才重绘。玻璃质感仅略变实。
  - **离屏卡片容器化**:`.device-card` 加 `content-visibility:auto` + `contain-intrinsic-size`,离屏卡(含其 blur)跳过渲染;在屏/展开卡正常;不支持的旧 WebView 优雅忽略。设备多时滚动 FPS 明显回升。
  - **减冗余重渲**:`burstRefresh` 4→2;删 block/unblock 里多余的显式 `renderDeviceList`(`requestForceRefresh` 已在轮询重渲一次)。
  - `node --check`(两段内联 JS)+ `version_consistency_check` 通过;**无 Go/C 改动,不触发 CI**(替换 webroot/index.html 即可,像 rc29/rc30)。版本 rc40 → rc41(570141)。

### Fixed (v5.7.0-rc40, 2026-05-25)
- **第 4 份审查报告 · G2 dpid 稳定性**(弱网 / iface 抖动下的崩溃环处理):
  - **P2-20 健康运行时不清 crashflag**(`src/dpid/cmd/dpid/main.go:runCapture`):`clearCrashFlag` 旧只在采集 open 失败转 blind / 干净退出时调;长时间健康运行后被 SIGKILL(OOM / iface flap / 硬杀)→ flag 残留 → 下次 `checkCrashLoop` 误判 → `ModeCrashLoop`。修:同一采集 attempt 健康跑满 5min 后起 goroutine 调 `clearCrashFlag`(attemptCtx 在 rebind 时取消,故只在真撑过 5min 才清)。
  - **P2-30 crash-loop 空转无超时拖死 launcher**(`main.go:idleUntilSignal`,仅 ModeCrashLoop 用):旧永久阻塞 → launcher 的 `waitpid` 永不返回 → 它自己的 cooldown 自愈也卡住。修:加 30min 超时分支 return 退出,让 launcher 重启 dpid 重评估。crash 窗口 60s/3 次,30min 后旧时间戳早过期 → 瞬时抖动自愈;持续故障自降到 ~30min 一次而非紧打循环。
  - **P2-18 dpid_guard 杀子进程过于激进**(`bin/hnc_dpid_guard.sh:kill_child`):SIGTERM 后只等 0.2s 就 SIGKILL,不够 dpid 清 BPF map / ringbuf / flush → pinned BPF 资源可能泄漏。修:轮询至多 ~2s(10×0.2s,提前退出)再 SIGKILL。
  - 改 `dpid`(Go)+ shell,**需 CI 重编 dpid**。`go vet ./...` + `go test ./output/` + `android/arm64` 交叉编译 + `sh -n` 全过。版本 rc39 → rc40(570140)。

### Fixed (v5.7.0-rc39, 2026-05-25)
- **第 4 份审查报告(rc32 .docx)新发现真问题 · G1 快赢**。该报告与前 3 份大量重叠(P1-1/1-2/1-3、P2-1/2-2 我已在 rc36-38 修);本组修它**新发现且确认为真**的项:
  - **P1-5 scheduler.c 16KB 静态 buffer 截断**(`daemon/hotspotd/scheduler.c:rebuild_from_rules`,唯一新 P1):`static char buf[16384]` + `fread(...sizeof-1)` 在 rules.json >16KB(~80+ 限速设备)时只读前 16KB → devices 对象 `}` 被截 → brace-count 找不到结尾 → `return 0` → `limited_macs` 空 → BPF tether offload 不被 disable → **被限速设备流量走 BPF fast-path 全速绕过 HTB,UI 显示限速实际满速,完全 silent**。修:`fseek`/`ftell` 取文件大小后 `malloc` 读全量(失败回退 65536),所有 return 路径 `free`。边界:仅当①设备多到 >16KB ②内核 BPF tether offload 生效 时触发;低成本作保险。
  - **P2-12 远程 SPA actionKey 去重过粗**(`daemon/hnc_httpd/web/app.js:actionKey`):per-device key 由 `'dev:'+mac` 改 `'dev:'+mac+':'+action` —— 同设备先点限速(in-flight)再点封锁不再被误判 busy 拒掉。
  - **P2-23 dpid 调 pm 缺 LD_LIBRARY_PATH**(`src/dpid/output/self_attrib.go` `loadSystemPkgs`/`loadPkgUIDs`):nohup 启动 Env 不全时 `pm` 可能 linker error → uid→pkg 全空 / 系统应用过滤失效。两处 exec 前 `cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH=/system/lib64:/system/lib")`。
  - **P2-28 出口探测只试 1.1.1.1**(`bin/hotspot_autostart.sh:detect_up_iface`):受限网络 1.1.1.1 不可达 → 出口探测失败 → NAT 不挂 → 客户端连上没网。改依次试 `1.1.1.1 / 223.5.5.5 / 114.114.114.114`,第一个探到 `dev` 即用。
  - **P2-25 alert 标记已读截断丢最新**(`src/dpid/alert/alert.go:MarkSeen`):旧代码按 map 随机序建 list 再留最后 1000,刚标记的可能被截掉 → 刷新又变未读。修:把本次 `ids` 放最前、再补其余、保留**前** 1000,确保最近的确认必留(alert id 是 `kind_mac_bucket`,sort.Strings 给不出时序,故不用 sort)。
  - 含 `hotspotd`(C)+ `hnc_httpd`/`dpid`(Go,app.js 经 go:embed)改动,**需 CI 重编**。`sh -n` + `node --check` + `go vet ./...` + `go test` + `android/arm64` 交叉编译 + scheduler.c 主机 `-fsyntax-only` 全过。版本 rc38 → rc39(570139)。
  - **P3 评估结论(应用户问)**:无一值得现在修。P3-16(alert XSS)= 误报(WebUI `renderAlertList` 已 `esc()`);P3-8(ip6tables `-m mac` 无能力探测)= 真但设备特定·有 IP/CONNMARK 兜底;其余 P3-9/11/12/13/15/17/18/19 = 微优化/设计接受/诊断精度,影响可忽略。

### Fixed (v5.7.0-rc38, 2026-05-25)
- **审查报告真问题修复 · C+D 组(轻量补丁 + 防未然)**。收尾确认为真的轻量项:
  - **DELAY-1 delay_set/clear 多次 json 写非原子**(`daemon/hnc_httpd/action_v5.go`):此前循环逐字段 `json_set.sh device` 写 4 个字段,中途失败留半状态。改用 `json_set_batch.sh device`(→ `hnc_json set-device-batch`:一次校验/备份/锁/提交,原子);hnc_json 缺失时该脚本自动退回逐字段串行(行为等价)。
  - **ESC-1 hnc_json json/raw 值反斜杠转义**(`bin/hnc_json`):`set-top`/`set-object-key` 对 `json`/`raw` 类型**不转义**反斜杠,但 awk -v 对任何值都吃一层 C 风格转义 → 合法 JSON 如 `{"p":"a\\b"}` 被写成 `{"p":"a\b"}`(静默损坏)。**已实测复现并验证修复**:统一对所有类型 `sed 's/\\/\\\\/g'`,删除错误的 json|raw 特例 + 改正误导注释。
  - **SEC-1 uninstall 备份未收权**(`uninstall.sh`):`tokens.json.last` 含远程访问 token,备份目录默认 755/文件 644 → 有 root 的其他模块可读。改:备份目录 `chmod 700`、`tokens.json.last` `chmod 600`。
  - **M1 dpid_supervisor netlink 防抖失效**(`src/dpid/cmd/dpid_supervisor/main.go`,防未然):`lastRebind` 是 `runChild` 局部变量、每次调用归零,命中 netlink 事件赋值后立即 return → 下次又归零 → `IsZero()` 恒真 → 防抖永不触发(staticcheck SA4006)。修:`lastRebind` 提到 `mainLoop` 栈、按指针传入 `runChild`,跨调用保活。注:该 Go 二进制是"最后兜底"启动器,当前实际很少跑(主用 C launcher / shell guard),此修为将来启用预防。
  - **死代码/加固清扫**:删 `bin/watchdog.sh` 死变量 `PROBE_INTERVAL_ACTIVE`(全脚本 0 引用,稳态实走 `$INTERVAL`)、`bin/apply_device_rule.sh` 未用 `IFS_ORIG`、`daemon/hnc_httpd/action.go` 未用 `rateToKbit`/`rateToMbps`(staticcheck U1000);`post-fs-data.sh` 给 rm 路径加引号 + 开机同时清 `json.lock`(配合 rc36 LOCK-1 统一锁);WebUI 全局整形输入 `min` 由 1 改 0.1(对齐后端 64kbit 下限,避免 sub-floor 输入触发后端报错)。
  - **未改(评估后)**:`capture/bpf.go` 的 `syscall.AttachLsf` 虽 deprecated 但仍可用,换 `x/net/bpf` 是非平凡重构、风险>收益,暂留;`middleware.go` 的 S1008、`server.go` 的 nil-map range 判断纯属风格,改动鉴权/核心路径不值当,保留。
  - 含 `hnc_httpd` + `dpid`(Go)改动,**需 CI 重编**。`sh -n` + `go vet ./...` + `go test ./output/` + `android/arm64` 交叉编译 + ESC-1 实测全过。版本 rc37 → rc38(570138)。**至此审查报告确认为真的问题(A/B/C/D)全部处理完毕。**

### Changed (v5.7.0-rc37, 2026-05-25)
- **审查报告真问题修复 · B 组(打包瘦身)**。纯 CI/打包改动(`.github/workflows/build.yml` + `.gitignore`),无运行时代码变更:
  - **PKG-1 hnc_watchdog 未 strip + 可能过期**:`bin/hnc_watchdog` 此前是**提交进 git 的预编译二进制**,而 CI 从无构建步骤 → 发布的是陈旧(改了 `src/dpid/cmd/hnc_watchdog` 也不会重编)且未 strip(3.1M)的版本;service.sh 优先用它(L405)。修:① 加 CI 步骤从源码构建 `bin/hnc_watchdog`(`-trimpath -ldflags="-s -w"`,与 hnc_dpid 同款,并断言已 strip);② 从 git 取消跟踪 + 加进 `.gitignore`(对齐 hnc_dpid/hnc_httpd 的"CI 产物不入库"约定)。此后每次 CI 重编为最新 + 已 strip(2.6M)。注:CI 用 `GOOS=android` 产物为 dynamically-linked(linker64),与 hnc_dpid 一致、设备已验证可用。
  - **PKG-2 发行 zip 全量打包开发产物**:`zip -rqX . ` 仅排除了 tools/ground_truth → `src/`(8.7M)、`docs/`、`test/`、`third_party_build/`、`third_party_prebuilt/`、`daemon/**` 下 `.go/.c/.h` 源码、`PATCH-NOTES-*.md` / 设计类 `.md` 都进了刷机包。运行时一概不依赖(已核 service/post-fs-data/bin 无引用;Go/C 源码编译产物在 bin/);加排除后刷机包减约 9MB。保留 README/CHANGELOG/SECURITY + 运行时目录。
  - 仅打包/CI 改动,**需 CI 重新走流程**产出瘦身包;YAML 已校验。版本 rc36 → rc37(570137)。

### Fixed (v5.7.0-rc36, 2026-05-25)
- **第三方审查报告(基于 rc32)逐条核查后的真问题修复 · A 组(功能/正确性)**。用户把项目发给多个 AI 审查;我对照 rc35 源码逐条验证,本组修确认为真且影响正确性的项(误报/已修/by-design 见 CHANGELOG 末尾说明,不动代码):
  - **GS-1 全局整形 init_tc 一致性缺口**(`bin/tc_manager.sh`):`init_tc` 用 `DEFAULT_RATE` 建 `1:1`,而全局整形 ceil 此前只在 `restore_rules` 末段恢复。ROM 把根 qdisc 换成 mq/noqueue → `ensure_egress_htb_ready`→`init_tc` 重建 → 1:1 退回全速,UI 仍显示开启,直到下次 restore 才纠回。修:抽 `apply_global_shaper_if_enabled <iface>`,在 `init_tc` 建好 HTB 树后 + `restore_rules` 共用同一逻辑;树重建后立刻把 1:1 ceil 压回 WAN 带宽。`set_global_shaper` 内的 `ensure_egress_htb_ready` 在树已就绪时直接返回,不会递归回 init_tc(已验证)。
  - **LOCK-1 两套 JSON 锁并发写同一 rules.json**(`bin/hnc_json` + `bin/json_set.sh`):`hnc_json` 用 `run/hnc_json.lock`,`json_set.sh` 用 `run/json.lock`;直接调 hnc_json 的写者(`json_set_batch.sh`)与走 json_set.sh 的写者并发时互不见锁,且 json_set.sh 内部 `top`(经 hnc_json)与 `device`(legacy)就用了不同锁。**报告建议的"1 行改 LOCKDIR 对齐"会死锁**(json_set.sh 持 json.lock 再桥接 hnc_json,非重入 mkdir 锁自锁)。修:`hnc_json` 写路径现在也先抢同一把 `json.lock`(外层)+ 保留 `hnc_json.lock`(内层);新增 `HNC_JSON_OUTER_LOCK_HELD=1` env,json_set.sh 桥接前导出,被桥接的 hnc_json 跳过外层锁避免死锁;`reclaim_stale_lock_dir` 加 `ts>0` 守卫,避免误拆 json_set.sh 那把"只写 pid 不写 ts"的活锁。并发实测:交错 15×`json_set.sh top` + 15×`json_set_batch device` 12s 全完成、**零丢写、终态合法、无死锁、无残留锁**。
  - **TC-1 init_tc 失败仍返回 0**(`bin/tc_manager.sh`):root htb add 3 次重试彻底失败后只装 ingress mirred 却 `return 0`,误导调用方。修:ingress mirred 装好后 `return 1` 如实上报(`ensure_egress_htb_ready` 的后置树检查本就能纠正,这里让 CLI/调用方拿到准确状态)。
  - **GS-2 global_shaper_set 写入不检 rc**(`daemon/hnc_httpd/action_global_shaper.go`):on 路径前两次 `json_set.sh top`(down/up)与 off 路径写 enabled 都忽略了 rc → 半状态。修:三次写全检 rc;down/up 任一失败显式落 `enabled=false` 防半状态后返回 error;off 写 enabled 检 rc。
  - 含 `hnc_httpd`(Go)改动,**需 CI 重编**。`sh -n`(tc_manager/hnc_json/json_set)+ `go vet` + `android/arm64` 交叉编译 + 并发冒烟全过。版本 rc35 → rc36(570136)。
  - **审查报告中的误报/已修/by-design(不改)**:M1 dpid_supervisor 防抖确为 bug 但该 Go 二进制是"最后兜底"启动器、CI 不构建/git 不跟踪 → 实际不发布不运行(暂不动,留待 C/D 组顺手);"dpid/httpd 未 strip"误报(CI 已 `-s -w`,只 `bin/hnc_watchdog` 真未 strip,B 组处理);"json_set_batch 没人用"误报(`apply_device_rule.sh` 在用);"global_shaper_off 残留 down/up"为 by-design(WebUI 预填上次值,`enabled=false` 已阻止 restore);"shell 注入 / auth_required=false 放行 / loopback 任意 app 可写 / WebUI 假数据"均已 fail-closed 或前序版本已修。

### Added (v5.7.0-rc35, 2026-05-25)
- **VPN 飞轮排除:可视化(卡片徽标)+ 可管理(WebUI)+ 单元测试**(用户选定的三项打包)。承 rc33/34 的引擎,补齐 UX 与测试:
  - **① 应用卡片标注**(`src/dpid/output/state.go`·`self_attrib.go`·`candidate.go` + `webroot/index.html`):`SelfApp` 新增 `flywheel_excluded`,在 Snapshot 里按三种来源置位——内置清单 / 用户清单(`flywheelExcludePkgs`)/ 导管自动识别(新增 `conduitUIDs`,由 expander 每 tick `SetConduitUIDs` 发布)。「应用」页对被排除的应用显示「 VPN/代理 · 不学习规则」徽标;未排除且已知包名的卡片上有「排除 · 不学习此应用规则」按钮,一键加入。
  - **② WebUI 管理**(`daemon/hnc_httpd/action_flywheel.go` 新增 + `api_v5.go` + `webroot/index.html`):设置页新增「飞轮排除名单 · VPN/代理」卡片,展示/添加/删除你**自定义**的排除包名。新 action `flywheel_exclude_set`(op=add|remove,pkg 校验为合法包名)load-modify-store `etc/flywheel_exclude.json`(原子写,镜像 `action_candidate.go`);`/api/config` 新增 `flywheel_exclude_user` 供前端回读。内置清单 + 导管识别始终生效、不在此管理(文案已注明)。
  - **③ Go 单元测试**(`src/dpid/output/flywheel_exclude_test.go` 新增,该包此前零测试):覆盖 `loadFlywheelExcludePkgs`(内置常驻 / 用户合并去空格 / 坏 JSON 降级到内置)、`IsFlywheelExcludedUID`+`IsFlywheelExcludedPkg`(VPN/普通/未知 uid、空包名)、构造器播种、`classifyTier`(high/med/low/shared/blocklist/SharedLearned 六种路径)。`flywheelExcludeFile` 由 const 改 var 以便测试覆盖路径。
  - 含 `dpid` + `hnc_httpd`(Go)改动,**需 CI 重编两者**。`go vet ./...` + `go test ./output/`(6 测试全过)+ `android/arm64` 交叉编译 + `node --check`(两段内联 JS)全通过。版本 rc34 → rc35(570135)。

### Changed (v5.7.0-rc34, 2026-05-25)
- **扩充 VPN/代理飞轮排除清单**(`src/dpid/output/flywheel_exclude.go`,承 rc33,应用户要求"多收录开源 VPN")。从各项目 GitHub 仓库的 `build.gradle(.kts)` 里**核实 `applicationId`** 后扩充内置清单:
  - **本会话已核实**:`io.github.trojan_gfw.igniter`(Igniter/trojan-gfw)、`net.mullvad.mullvadvpn`(Mullvad,开源)、`eu.faircode.netguard`(NetGuard,开源)、`com.celzero.bravedns`(Rethink DNS+Firewall,开源)、`io.nekohasekai.sfa`(sing-box SFA)、`com.v2ray.ang`(v2rayNG)、`com.github.shadowsocks`、`app.hiddify.com`(Hiddify)。
  - **高把握新增**(权威文档/Play id):`org.outline.android.client`(Outline/Jigsaw)、`moe.matsuri.lite`(Matsuri)、`com.cloudflare.onedotonedotonedotone`(Cloudflare 1.1.1.1/WARP)、`com.windscribe.vpn`(Windscribe)、`com.surfshark.vpnclient.android`(Surfshark)、`com.adguard.android`(AdGuard)。
  - **截图佐证**:用户截图里的 Clash Meta for Android = `com.github.metacubex.clash.meta`,rc33 已在清单内。
  - 清单现覆盖 Clash 三件套 / v2rayNG / sing-box·SagerNet 家族(SFA·SagerNet·NekoBox·Matsuri)/ shadowsocks / trojan / WireGuard / OpenVPN(Connect + ics-openvpn)/ Tor·Orbot / 本地 VPN 防火墙(NetGuard·RethinkDNS·AdGuard)及主流商业 VPN(Proton·Nord·Express·Mullvad·Windscribe·Surfshark·WARP·Tailscale·Outline)。
  - 清单外的 VPN 仍由 rc33 的「导管型 uid 自动识别」(≥8 个陌生主域)兜底;用户也可编辑 `/data/local/hnc/etc/flywheel_exclude.json` 自行增删(5min 内热加载)。包名写错只是不匹配、无副作用。
  - 纯清单数据改动(`dpid` Go),**需 CI 重编 dpid**。`go vet ./...` + `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build ./...` 通过。版本 rc33 → rc34(570134)。

### Fixed (v5.7.0-rc33, 2026-05-25)
- **修飞轮把 VPN/代理应用的流量错记成它的规则**(`src/dpid/output/`,用户开 FlClash 时发现 `capcom.co.jp` 等被晋级成「FlClash」的规则)。
  - **根因**:dpid 靠内核 uid 地面真值(`/proc/net` socket 属主)把 SNI 归因到 app。但 VPN/代理(Clash/v2rayNG/sing-box…)开着时,它**重新发起**别的 app 的所有流量 → 这些被代理流量的 socket 属主 uid 就是 VPN 的 → 飞轮把它们的域名错挂到 VPN(走法2 晋级出 `autopromo_capcom_co_jp → FlClash`)。
  - **修法两层**(`flywheel_exclude.go` 新增 + `candidate.go`/`auto_expand.go`/`self_attrib.go` 改):
    - **① 显式排除清单**:内置常见 VPN/代理包名(FlClash `com.follow.clash`、Clash、v2rayNG、sing-box、shadowsocks、WireGuard、Tailscale、Orbot 等)+ 用户可编辑 `/data/local/hnc/etc/flywheel_exclude.json`(`{"exclude_pkgs":[...]}`,随 pkg 缓存 TTL 5min 热加载)。这些 uid 在**观察期**(走法1+走法2)就被跳过,从不进飞轮,镜像既有 `IsSystemUID` 的系统应用过滤。
    - **② 导管型 uid 自动识别**:一个 uid 在累积器里关联 ≥8 个**互不相关的陌生主域**(`conduitApexThreshold`)= 典型 VPN/代理/浏览器特征 → 禁止其**自动**晋级(手动一键 promote 仍可,用户说了算)。兜住清单没覆盖的长尾。
    - **③ 自动降级历史错误规则**:每 tick 扫已晋级规则,凡归因 uid/包名命中排除清单(按 `Evidence.UIDPkg` 稳健匹配,uid 回收也不怕)或被判为导管 → 删除该规则并标 `SharedLearned` 不再复活。用户现有的 `capcom→FlClash` 会在刷 rc33 后**自动清掉**。
  - **边界**:VPN 仍正常显示在「我的应用」列表(它确实有那些连接)——只是不再据其(代理的)流量造 app 规则。需要加别的 VPN 自己编辑 `flywheel_exclude.json` 即可。
  - 含 `dpid`(Go)改动,**需 CI 重编 dpid**。`go vet ./...` + `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build ./...` 通过。版本 rc32 → rc33(570133)。

### Added (v5.7.0-rc32, 2026-05-25)
- **全局带宽整形器(opt-in,默认关)—— 整个热点设 WAN 带宽上限 + AQM 抗 bufferbloat**(`bin/tc_manager.sh` / `daemon/hnc_httpd/action_global_shaper.go` / `api_v5.go` / `webroot/index.html`)。用户从 roadmap 选「手动填带宽·默认关」方案落地:
  - **原理**:给整个热点的 HTB 父类 `1:1` 的 `ceil` 设成 WAN 带宽(egress on AP iface = 客户端下载;`ifb0` = 客户端上传),并把默认类 `1:9999` 叶子升级成最优 AQM(`cake besteffort → fq_codel → sfq`)。HTB 借用模型下所有子类(每设备 class + 默认类)都借不出 `1:1` 的 ceil → 总吞吐受 WAN 瓶颈管;此时队列排在我们能管的叶子上,AQM 才压得住 bufferbloat(AQM 只在「我们就是瓶颈」时才有效)。
  - **后端**:新增 action `global_shaper_set`(`action_global_shaper.go`,params `enabled`/`rate_down`/`rate_up`,复用 `validateRate`,`tc_htb=false` 直接拒)→ `tc_manager.sh global_shaper <iface> <on|off> <down> <up>`(新增 `set_global_shaper` + `global_shaper_default_leaf`,走 `tc_action_lock` 串行 + 短重试)。状态持久化到 rules.json 顶层 `global_shaper_enabled/down/up`(`json_set.sh top`),`restore_rules` 重启后据此恢复,**关闭时复位 `1:1` 回 `DEFAULT_RATE`**。`/api/config` 暴露三字段供前端回读。
  - **前端(本机设置页)**:新增「全局带宽整形 · 进阶 · 默认关」卡片——开关 + WAN 上/下行带宽(Mbps,和宽带套餐一致)+「应用整形」按钮;`tc_htb=false` 时禁用(`isDownlinkLimitSupported` 门控);开关关闭即时下发 disable。WAN Mbps ↔ tc 速率字符串由 `wanMbpsToRate`/`rateToWanMbps` 在边界转换。
  - **诚实边界**:这是**固定**整形——填多少按多少限。蜂窝速率乱跳、固定值大部分时间偏差大(本内核大概率无 CAKE autorate 自适应),蜂窝收益有限;**稳定链路(光猫/WISP/WiFi 中继)才是主战场**。默认关 → 不开则完全不影响每设备限速/低延迟,**不用的人零风险**。UI/CHANGELOG 均如实标注。
  - 含 Go 改动,**需 CI 重编 hnc_httpd**。`sh -n`(tc_manager.sh)+ `node --check`(两段内联 JS)+ `go vet` + `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build` 均通过。版本 rc31 → rc32(570132)。

### Added (v5.7.0-rc31, 2026-05-25)
- **远程 WebUI 功能对齐本机 —— 设备卡片在用 app 展示 + 每设备低延迟开关**(`daemon/hnc_httpd/web/app.js`)。本机 KSU WebUI(`webroot/index.html`)在 rc20/rc22 加的两个能力此前远程 SPA 没有,这版补齐:
  - **① 设备卡片直接显示「在用」的 app**:`renderCard` 读 `/api/devices` 已带的 `dpi_apps`(dpid 按 MAC 上报的 `{name,category,confidence,count}`),在卡片正文渲染最多 4 个蓝色 app 标签,`confidence=low` 标「?」,hover 看分类/命中次数。和本机折叠卡一致——不藏二级页。
  - **② 每设备「低延迟(智能队列)」开关**:动作栏加「低延迟」按钮,开启后变「低延迟·关」+ 卡片亮蓝色「低延迟」角标;走后端已有的 `rule_sqm`(`actionDeviceSQMSet` → 叶子换 CAKE/fq_codel/sfq)。门控对齐本机:新增 `remoteCapBool()` 三态读 `/api/capabilities`,`tc_htb=false` 时禁用按钮(后端也会拒,前端先拦避免无谓往返);与延迟注入互斥(`delayOn` 时禁用,两者抢叶子)。
  - 走 `callAction('rule_sqm', {mac, enabled})` + 统一 `handleActionResult` toast/刷新链路,与远程已有的限速/延迟写操作一致(CSRF header、actionInFlight 去重、超时后强刷)。
  - web 资源经 `go:embed`(`embed.go`)打进 hnc_httpd 二进制,**本版需 CI 重编**。`node --check`(app.js)+ `go vet` + `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build` 均通过。版本 rc30 → rc31(570131)。

### Added (v5.7.0-rc30, 2026-05-25)
- **候选角标 —— 陌生主域待确认时,底部「应用」导航项亮红点**(`webroot/index.html`)。承 rc29:rc29 修好了「未匹配 SNI」卡如实讲走法2 的主域候选,但用户得**主动进应用页**才看得到。rc30 补全可发现性:
  - 新增 `updateAppsNavDot(self)` + `startCandidateBadgePoll()`:`init()` 里和 `startPolling()` 一起启动,**每 25s 跨页面轮询** `/api/dpi_state`,当 `self.candidate_high > 0`(走法2 累积到「证据充分、达 HIGH 可晋级」的全新主域名)时,在底部导航「应用」项右上角亮一颗红点(`.nav-dot`,带微光),提醒去「自动识别候选」区一键确认/拒绝。
  - 进应用页时 `appsLoad` 也会同步刷新角标(`updateAppsNavDot(self)`);候选清空后红点自动熄灭。
  - 为什么用 `candidate_high` 而非 `candidate_pending`:`pending` 含一两次命中的弱候选(window=1/hits=1,噪音多),`high` 才是达到晋级证据门槛的——只在「真的该看一眼」时打扰用户,避免角标常亮失去意义。
  - 纯前端,`node --check`(两段内联 JS)通过,不用重编。版本 rc29 → rc30(570130)。

### Fixed (v5.7.0-rc29, 2026-05-25)
- **修"未匹配的 SNI"卡误导 —— 它只讲陌生子域、无视陌生主域候选**(`webroot/index.html` `appsRenderUnmatched`,用户提出"飞轮有没有把陌生主域名加进去")。后端是**两条独立轨**:
  - 走法1 `unmatched_snis_pending` = 没匹配规则的**子域**(完整 SNI)→ auto-expand 队列。
  - 走法2 `candidate_pending` = **全新主域名(apex)** 累积器 → "自动识别候选"区(`appsRenderCandidates`,可一键 promote / 拒绝)。真机已证明在工作:`candidate_accum.json` 抓到 `claude.com`/`idouyinvod.com`/`proxyinfo.net`,`_auto_promoted.json` 已晋级 claude.com→Claude、抖音。
  - **bug**:`appsRenderUnmatched` 只看走法1,当子域队列为 0 时直接显示"[OK] 规则集已覆盖所有抓到的 SNI · 没有陌生子域",**完全不提走法2 的主域候选** → 即使有 3 个全新主域在排队,也喊"全覆盖" → 用户误以为主域名没被识别。
  - **修复**:子域队列空、但 `candidate_pending > 0` 时,卡片改显示"子域已覆盖;另有 N 个陌生主域名在候选区(其中 M 个已达 HIGH 可晋级)· 见下方'自动识别候选'",指向走法2 审批区;真·两轨全空时文案补上"也没有陌生主域候选(走法2)"。
  - 说明(非本版改):走法2 自动晋级需 ≥3 窗口 + ≥6 命中(`candPromoteMinWindows/Hits`);真机候选多为 Windows=1/hits=1(app 只用过一两次),所以"已晋级 2"目前是手动 promote 的,自动晋级要该 app 多用几次累积到阈值才会触发——这是保守设计,不是 bug。纯前端,`node --check` 通过,不用重编。版本 rc28 → rc29(570129)。

### Changed (v5.7.0-rc28, 2026-05-25)
- **「开机自动开热点」补齐兼容性 + 自动降级**(`bin/hotspot_autostart.sh`,应用户提问)。
  - **启动逐级降级**:`1a` `start-softap -b any`(现代/ColorOS 主力,`-b any` 避开 band error 18)→ `1b` **不带 `-b` 的旧式 start-softap**(老 Android / 不认 `-b` 的 ROM 自动降级)→ `1c` 等 5s 重试一轮(WifiService 刚就绪首次可能失败)→ `2` `cmd tethering tether wifi` → `3` `svc wifi hotspot enable`。逐个尝试直到成功或全部失败(失败 `exit 1` + 记日志)。
  - **方法感知的 NAT**:记 `START_METHOD`。本地热点(`softap_local`,系统不做共享)才 `setup_nat` 自建 `ip_forward`+`MASQUERADE`+`FORWARD`;走系统原生共享(`2`/`3`,**自带 NAT**)则**跳过自建**,避免和系统 tetherctrl 的 NAT 冲突。
  - **出口自适应**(承 rc26):`detect_up_iface` 用 `ip route get` —— VPN(`tun0`)/ 蜂窝(`rmnet`)/ WiFi 上联自动切;VPN 关了下次起会自动改挂到 rmnet。NAT 接口轮询等就绪(承 rc27)。
  - 全程 best-effort:每步失败不致命、日志可查;彻底起不来时 UI 已如实提示改从系统设置开。`sh -n` 通过;纯 shell,不用重编。版本 rc27 → rc28(570128)。

### Fixed (v5.7.0-rc27, 2026-05-25)
- **开机自动开热点(含流量共享)真机端到端验证通过** + 加可靠性补丁(`bin/hotspot_autostart.sh`)。用户用 rc26 的等效命令实测:`start-softap -b any` 起本地热点(`wlan2` + `10.126.123.0/24`)→ `ip route get` 探出口(此机经 VPN `tun0`)→ `ip_forward`+`MASQUERADE`+`FORWARD` → **另一台设备连上能正常上网**。A 方案(本地热点 + 模块自建 NAT)在 ColorOS 上完整跑通。
  - **补丁**:`setup_nat` 起热点后由"固定 `sleep 2`"改为**轮询等热点接口拿到 IP(最多 ~8s)**。真机 `wlan2` 约 5s 才有 IP,开机时系统更忙,旧的 2s 可能在接口就绪前就放弃 → 漏挂 NAT → 客户端没网。轮询确保与已验证的手动流程一致。
  - 至此 ColorOS"开机自启热点"链路打通:rc24(异步不卡死)+ rc25(`start-softap -b any` / 删 `svc wifi enable` / 自建 NAT / UI 诚实标注)+ rc26(`ip route get` 出口探测)+ rc27(轮询接口就绪)。
  - `sh -n` 通过;纯 shell,不用重编。验证:刷后关手动热点 → 点「立即启动」或重启 → 另一台连上即可上网。版本 rc26 → rc27(570127)。

### Fixed (v5.7.0-rc26, 2026-05-25)
- **修 rc25 自建 NAT 的「上联口探测」bug**(`bin/hotspot_autostart.sh`)。真机干净测试(手动热点关闭)确认:`cmd wifi start-softap ... -b any` 后 **`wlan2` 起来并带 `10.126.123.0/24` 子网** → 本地热点会给客户端发 IP,A 方案地基成立。但 rc25 的 `detect_up_iface` 用 `ip route show default` 取上联接口 —— **Android 用策略路由(per-network 路由表),main 表常常没有 default route**,所以探到空 → `setup_nat` 走"找不到 up"分支直接跳过 → 客户端永远没网。
  - **修复**:`detect_up_iface` 改用 `ip route get 1.1.1.1` 解析实际互联网出口接口(`rmnet_data2` / VPN `tun0` 都能正确取到;纯 `${var#*dev }` 参数展开,不依赖 awk/sed)。这样 `setup_nat` 才能正确挂上 MASQUERADE。
  - 其余同 rc25:start-softap `-b any`、删 `svc wifi enable`、`stop` 撤 NAT、UI 诚实标注 ColorOS 限制。
  - [注意] 仍需真机端到端验证:刷后**关掉手动热点** → 点「立即启动」(或 `hotspot_autostart.sh start-now`)→ 另一台设备连上 → 看能否上网。VPN(tun0)在跑时,转发流量能否过 VPN 取决于该 VPN 的实现,属另一回事。
  - `sh -n` 通过、参数解析已单测;纯 shell,不用重编。版本 rc25 → rc26(570126)。

### Fixed (v5.7.0-rc25, 2026-05-25)
- **开机自动开热点(ColorOS)真机诊断后修复**(`bin/hotspot_autostart.sh` + `webroot/index.html`)。真机 `cmd wifi` 探测结论:
  - `cmd tethering tether wifi` → **No shell command implementation**;`svc wifi hotspot` → 不存在 —— ColorOS **这两个兜底是死的**。
  - `cmd wifi start-softap` 能用,但**不带 `-b` 会撞频段** → `Soft AP start failed with tether error: 18`;`-b 5` / `-b any` **成功**。且它起的是**本地热点**(Android 明说 shell 命令不激活 internet tethering),系统不给它做 NAT/共享。
  - 之前脚本里的 `svc wifi enable` 是多余的(softap 不需要开 STA WiFi,实测 WiFi 关着也能起),反而会**无谓打开用户的 WiFi**。
  - **改动**:① start-softap 加 `-b any`(固件自选可用频段);② 删 `svc wifi enable`,只等 WifiService 可响应;③ **A 方向(自建共享)**:起热点成功后 `setup_nat` —— 检测上联(默认路由口)+ 本地热点口,`echo 1 > .../ip_forward` + `iptables -t nat MASQUERADE -o 上联` + `FORWARD` 放行(全 best-effort、幂等),让客户端用手机流量上网;`stop` 时 `teardown_nat` 撤掉;④ **B 方向(诚实标注)**:热点面板描述 + 技术说明如实写明 ColorOS 限制 + "没网就改从系统设置手动开"。
  - [注意] **本地热点能否给客户端发 IP / NAT 后能否上网,仍需真机验证**(要先关掉手动热点再测,避免频段冲突)。若本地热点这条路在该机型不通,只能走系统设置——UI 已如实说明。
  - 纯 shell + 前端,`sh -n` / `node --check` 通过,不用重编。版本 rc24 → rc25(570125)。

### Fixed (v5.7.0-rc24, 2026-05-25)
- **热点「立即启动」后端超时 + WebUI 卡死**(真机)。根因两条叠加:(a) `bin/hotspot_autostart.sh` 的 `start` 子命令**无条件 sleep 开机延迟 `hotspot_delay`(默认 60s)**,手动「立即启动」也照睡;(b) `daemon/hnc_httpd/action_v5.go:actionHotspotStart` 用 `runBin` **同步**跑该脚本,而 `handleAction` 期间持**全局写锁 `stateMu.Lock()`** → 所有 `/api/devices`/`/api/live` 轮询被阻塞 → 前端 ~9s(curl `--max-time 6` + `withTimeout 9000`)必超时报「后端无响应」、UI 冻住。
  - **修复**:`hotspot_autostart.sh` 新增 `start-now`(= `start` 但跳过延迟,SELinux/wifi/重试逻辑复用);`actionHotspotStart` 改为 `runBinDetached(... "start-now")` **异步立即返回**(不持锁久等);`webroot/index.html` 「立即启动」处理改为触发后**轮询 `/api/live` 的 `hotspot_active`**(每 2s,最多 ~24s):起来了报「热点已启动」并刷新,超时报「未就绪,请看 hotspot.log」。不再卡死、不再误报超时。开机后台路径(`service.sh`)仍用 `start`(保留延迟)。
  - 注:能否真正点亮 AP 取决于 ColorOS 是否放行 `cmd wifi start-softap`/`cmd tethering`/`svc wifi hotspot enable`——失败需看 `/data/local/hnc/logs/hotspot.log` 定位,属环境问题。
- **每设备「低延迟」开关报 `SQM_APPLY_MODE=no_aqm`**(真机,rc22 的 TC_ACTION_BUSY 已修)。根因:`bin/tc_manager.sh:device_sqm_leaf` 只试 `cake` → `fq_codel`,你这台内核两者都装不上就 `return 1`。**修复**:cake/fq_codel 之后**加 `sfq perturb 10` 兜底**(每流公平、缓解 bufferbloat;`init_tc` 默认叶子早就 `fq_codel || sfq`,sfq 几乎必有),只有连 sfq 都没有才算真无 AQM;前端 `低延迟` 文案在无 CAKE/fq_codel 时提示「用 sfq 兜底(效果略弱)」。这样低延迟在更多内核上可用。
- 「低延迟 + 高速」其他优化(回应用户):核心是「HTB 限速做瓶颈 + AQM 叶子压队列延迟」,本版补全了叶子的 sfq 兜底;rc18 的 netem `limit` 按速率缩放已避免限速压低吞吐。全局带宽整形(整个热点抗 bufferbloat)属架构级,留待真机验证 A/B 后再议。
- 验证:`sh -n`(hotspot_autostart/tc_manager)、`go vet`+`CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build`、`node --check` 均通过。[注意] 有一处 Go 改动,需 CI 重编 `hnc_httpd`。版本 rc23 → rc24(570124)。

### Fixed (v5.7.0-rc23, 2026-05-25)
- **设置页"运行状态"面板整块是硬编码假值 → 改为真实数据**(`webroot/index.html`,设备卡+应用页"断连数据"扫描的结果)。原来 4 行全是写死字面量、无任何 JS/接口喂数据:hotspotd "PID 18432 · RES 4.2 MB"、tc 规则数 "11"、iptables "7 chains"、watchdog "运行中"——永远是这串假的。**修复**:进设置页(`refreshLocalDiagnostics`)时新增 `fetchRunStatus()`,本机 KSU WebUI 走 kexec 实采:hotspotd `pidof`+`/proc/$pid/status` 的 VmRSS、`tc qdisc/class` 对象数、`iptables/ip6tables -t mangle` 里 `0x800000` 规则数、`hnc_watchdog` 存活;采不到显示 `—`,远程(无 kexec)显示"远程不可读"——不再展示假数字。
- **"热点接口"行写死 wlan2 → 接真实接口**:改读 `state.hotspotIface`(来自 `/api/live`/`/api/iface_info`),非 wlan2 的设备不再显示错的接口。**删掉无真实来源的假"上联接口 rmnet0"行**(IFB 上联接口在运行期才探测,前端无可靠来源,留着只会误导)。
- **核实"开机自动开热点"是真的可用**(应用户要求):整条链路真实——UI 开关(`#hs-autostart` 4920)→ `hotspot_save` 写 `rules.json` 的 `hotspot_auto` → 开机 `service.sh:464` 读到 true 就跑 `hotspot_autostart.sh start` → 该脚本用 `cmd wifi start-softap`(A13+)/`cmd tethering tether wifi`/`svc wifi hotspot enable` 真启 AP 并补 SELinux;开关回读也已接 `cfg.hotspot_autostart`(11907)。**不是假功能**;能否真正点亮 AP 取决于 ColorOS 是否放行这些命令,需真机验证(开开关→重启→看 `logs/hotspot.log`)。
- 纯前端改动,`node --check` 通过,不用重编二进制。版本 rc22 → rc23(570123)。

### Fixed (v5.7.0-rc22, 2026-05-25)
- **每设备「低延迟」开关点了报 `TC_ACTION_BUSY=1`(rc20 功能的真机 bug)**(`bin/tc_manager.sh`)。根因:点开关的瞬间,tc 全局锁(`tc_action_lock`)被 watchdog 的 restore/health 等后台 tc 动作短暂占着,而 `set_sqm` 的 CLI 包装是 `tc_action_lock || exit 12`——抢不到锁就**立刻失败**。`set_limit`/`set_delay` 共用同一把锁但用户是在空窗期点的所以成功,`set_sqm` 不巧每次都撞上 → 一直"用不了"。**修复**:`set_sqm` 获取锁改为**短重试循环**(最多 12×0.25s ≈ 3s;`tc_action_lock` 本身还会回收 >25s 的陈旧锁),骑过 watchdog 的短暂占用再执行。
- **设备卡片"在用 app"一直空、看着像假的**(`webroot/index.html`)。`renderCard` 早就在**折叠卡片头部**(IP/MAC 下方)渲染 `dpiLine`("在用 [app 徽章]",rc5 加的),但前端设备模型(`fetchDevices` 的 `DEVICES.push`)**从没把 `/api/devices` 返回的 `dpi_apps` 字段映射进去** → `d.dpi_apps` 恒为空 → `dpiLine` 永远是空串 → 永不显示。不是假数据,是**数据没接上**(后端 `server.go dpiAppsByMAC` 一直在提供)。**修复**:模型补 `dpi_apps` 映射。这样 dpid 识别到该客户端流量后,**折叠状态的设备卡上直接显示"在用 XXX"**(无需展开进二级页)——正是你要的。识别为空仍属正常(dpid 还没抓到该客户端的流量)。
- 纯 shell + 前端改动,`sh -n` / `node --check` 通过,**不用重编二进制**。版本 rc21 → rc22(570122)。

### Removed (v5.7.0-rc21, 2026-05-24)
- **删除旧的全局 SQM(设置页那张复杂又基本用不上的卡)** —— rc20 的每设备「低延迟」开关已经取代它。彻底移除,避免留"假/死"代码:
  - **前端**(`webroot/index.html`):移除 SQM 设置卡 HTML(Smart Queue 行 + `.sqm-control-panel` 三排按钮)、`.sqm-*` CSS、全部 SQM JS(`normalizeSqm*`/`sqm*Label`/`sqmPresetDetail`/`applySqmStatus`/`updateSqmPanel`/`fetchSQM`/`setSqmBackend`/`fillCardWithSqmPreset`、`data-sqm-*` 与 `sqm-gray-diag` 点击处理、init 的 `fetchSQM()`/诊断页的 `await fetchSQM()`、`state.sqm*` 字段)、以及设备卡延迟区那个依赖 SQM 预设的"填入预设"按钮 + 处理。删后 grep 确认 index.html **零残留旧 SQM 引用**,`node --check` 双 script 块均通过。
  - **后端**:删 `daemon/hnc_httpd/api_sqm_v53.go`、`action_sqm_v53.go`;移除 `/api/sqm` 路由(`server.go`)、middleware loopback 白名单条目、`sqm_set` action 注册(`action.go`);删 `bin/sqm_manager.sh`、`bin/sqm_gray_diag.sh`。`go build`(android/arm64)通过 → 编译器确认无悬空引用。
  - **测试/CI**:删 5 个 `test/unit/test_sqm_v53*.sh`(测的是已删功能);从 `test_ci_preflight_artifact_gate.sh`/`test_artifact_release_rc5.sh` 的必需文件清单移除 `bin/sqm_manager.sh`;从 `bin/artifact_sanity_check.sh` 移除 `sqm_manager.sh` 必需项 + `/api/sqm` 符号校验。CI 关键路径(`ci_preflight.sh`/`build.sh`/`version_consistency_check.sh`)无 SQM 依赖,已确认不破。
  - 保留:每设备「低延迟」(`rule_sqm`/`set_sqm`/`device_sqm_leaf`/`sqm_enabled`)完整不动。已知遗留:`bin/rc_selfcheck_v53.sh`、`bin/hnc_cleanup_test_rules_v53.sh` 这两个 v5.3 手动诊断脚本里还提到 `/api/sqm`(非 CI、非运行时,404 时优雅降级),暂留。[注意] Go 改动需 CI 重编 `hnc_httpd`。版本 rc20 → rc21(570121)。

### Added (v5.7.0-rc20, 2026-05-24)
- **每设备「低延迟」开关 —— 做进设备卡片(取代设置页那个复杂的全局 SQM)**。展开任一设备卡 → 新的「低延迟」一键开关 → 把该设备 HTB class 的叶子 qdisc 换成 **CAKE/fq_codel(AQM)**,这台设备自己跑满时也跟手;关闭则换回按速率缩放的 netem 占位。
  - **为什么做成每设备**:全局 SQM 在设置页"太复杂、基本用不上";而"低延迟"恰恰是**单设备 + 已限速**时最有效(限速给这台造了瓶颈,队列就排在我们能管的叶子上,AQM 才压得住延迟)。UI hint 写明"配合限速效果最佳"。
  - **互斥**:与延迟/弱网注入互斥(同一个叶子:一个压低延迟、一个注入延迟)。卡片上注入了延迟时,低延迟开关禁用并提示;后端 `device_sqm_leaf` 也会在叶子已有真实 netem(delay/loss)时不抢。
  - **持久化 + restore**:`rules.json` per-device 加 `sqm_enabled`;开机/切热点 `restore_rules` 解析并 `set_sqm on` 恢复(连"只开低延迟、没限速"的设备也会建好 class + AQM 叶子),不会切热点后丢失。
  - **链路**(改动文件):前端卡片开关 `data-action="toggle-sqm"` → `applySqmBackend` → `apiAction('rule_sqm')`;Go `action_dev_sqm.go: actionDeviceSQMSet`(镜像 delay 路径:解析 iface/mark_id/ip,`tc_htb` 不支持则拒绝)→ `apply_device_rule.sh alloc_mid`(复用)+ `tc_manager.sh set_sqm`(新增 `set_sqm`/`device_sqm_leaf` + CLI dispatch)+ `json_set.sh device … sqm_enabled`;`action.go` 注册 `rule_sqm`;`server.go` 把 `sqm_enabled` 加进 `/api/devices` 字段白名单;`index.html` 设备模型加 `sqm`、卡片加低延迟 section + 点击处理。
  - cake 不支持自动退 fq_codel,都没有则提示无 AQM;`tc_htb` 不支持时开关在 UI 灰掉。[注意] **Go 改动,需 CI 重编 `hnc_httpd`**;`go vet` + `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build` + `node --check` + `sh -n` 均通过。(设置页旧全局 SQM 卡暂留,后续看是否简化/移除。)版本 rc19 → rc20(570120)。

### Fixed (v5.7.0-rc19, 2026-05-24)
- **修复"SQM 一点就报错"——设置页 SQM 任意按钮点了都弹「SQM 切换失败」**(`bin/sqm_manager.sh`)。根因:`actionSQMSet` → `sqm_manager.sh apply` → `apply_default_leaf` 是**增量**应用(只在已存在的 HTB 树上替换默认类 `1:9999` 的叶子 qdisc),它要求 `qdisc htb 1:` 和 `class htb 1:9999` 已经存在;**否则 `return 3`/`return 4` 硬失败**。但 HTB 队列树只在 `set_limit`(第一次给某设备设限速)时经 `ensure_egress_htb_ready→init_tc` **惰性创建**,开机 / 开热点都不主动建。**结果:只要你没给任何设备设过限速,点 SQM 的任意模式/档位都命中 rc=3「HTB root 1: not found」→ 前端每次 toast「SQM 切换失败: sqm apply failed」**——SQM 实际上从来没法独立用。
  - **修复**:`apply_default_leaf` 在热点网卡存在、但 HTB 根缺失时,先 `sh tc_manager.sh init "$iface"` 把树建起来(幂等,建 root + 默认类 1:9999 + fq_codel 叶子),再做增量叶子替换;若 bootstrap 仍失败(如内核真不支持 HTB),改为**优雅保存 `return 0`**(stderr/log 给 WARN)而不是硬报错——前端不再误报失败。默认类缺失同样改为优雅保存。
  - 这样 SQM 在"开了热点但没设任何限速"的常见场景下**能真正生效**(给默认类挂上 fq_codel/CAKE AQM 叶子),而不是一点就红。纯 shell,`sh -n` 通过,不用重编。
  - [注意] 注:之前讨论的"把低延迟做成每设备卡片开关 / 全局带宽整形(`1:1` ceil)"是更大的方向,本版**先按下不表**,只修这个一点就报错的 bug。版本 rc18 → rc19(570119)。

### Changed (v5.7.0-rc18, 2026-05-24)
- **限速/延迟引擎:兼容性 + 优化(多代理审查后落地最值的两项,纯 `tc_manager.sh` shell 改动,不用重编)**。
  - **① 上行限速 police 兜底(兼容性,影响最大)**(`bin/tc_manager.sh`)。`capability_probe.sh` 早就会算出 `uplink_mode=police`——当 IFB/mirred 不可用(常见于 vendor wifi 驱动、缺 `act_mirred`/`ifb` 的 GKI)但 tc `police` 可用时,本可用 ingress police 限上行;**但 `tc_manager.sh` 从来没消费这个字段**,导致这些机器上行限速**静默失效**(就是界面"上行不支持"那批设备)。现在 `set_limit` 在 `uplink_supported_runtime` 为假时,先尝试 **逐客户端 ingress police(按源 IP,在热点网卡 `ffff:` 上,无需 IFB)**:`cap_uplink_mode_value`/`ensure_ingress_qdisc`/`set_uplink_police`/`clear_uplink_police`。成功 → `return 0`(完整生效,UI 如实显示上行已限);失败或无 police → `return 8`(只下行,与旧行为完全一致)。`set_limit` 清除路径与 `remove_device` 都加了 `clear_uplink_police` 清理。目前 IPv4(v6 上行 police 留作后续);best-effort,任何失败都不劣于"本来就没有上行"。
  - **② netem 队列 `limit` 按速率缩放(正确性/吞吐)**(`bin/tc_manager.sh`)。旧的固定 `limit 100` 在 >~50Mbit 时只有 ~1ms 缓冲,**尾丢把实际吞吐压到限速值以下、还多丢包**。新增 `netem_limit_pkts`(`packets ≈ rate_bps×(delay+jitter+50ms)/8/1500`,clamp `[100,20000]`)+ `rate_to_bps`:低速率仍是小队列(下限 100,**不增延迟**),高速率/带延迟按 BDP 放大。三处接入:`netem_leaf_replace_zero`(占位叶子用慷慨值,使不限速的默认类不再成瓶颈)、`set_netem_only`(延迟路径按"查到的类速率+延迟"算)、`set_limit` 设速率后回调新的 `tune_leaf_netem_limit` 把占位 netem 队列对齐到刚生效的实际速率(只动零延迟占位叶子,不碰真延迟/丢包 netem 与 fq_codel/cake SQM 叶子)。
  - **未改、确认是好的**:netem↔HTB 解耦、能力探测用真 dummy 网卡实测、C rtnetlink 工具绕 ColorOS 坏 tc、oplus-netd 占根 qdisc 时诚实退出。**eBPF 维持现状**(读 netd map 的字节统计本就稳、可移植;明确不引入 tc-bpf/XDP,那会按内核编译 BPF 对象、反而降兼容)。审查另记的 CAKE 补参数 / u32→flower 属架构级,留作可选大改。`sh -n` 通过,awk 数学已单测。版本 rc17 → rc18(570118)。

### Fixed (v5.7.0-rc17, 2026-05-24)
- **收尾根因 A 的最后一处 `/system/bin` 依赖:`hnc_watchdog`(Go 主守护)的硬编码 `/system/bin/sh`**。承 rc16 把 supervision 栈扫了一遍:
  - `dpid_supervisor`(Go 兜底 launcher)**本就完全免疫**——`realBin` 是绝对 `/data` 路径、netlink 走直接 syscall(不 shell out `ip`)、计时用 Go timer、只 `exec` 绝对路径的 dpid 二进制。无需改。
  - `dpid` 核心抓包**无任何 shell-out**;它的 `pm`/`dumpsys`/`cmd`/`app_process` 都是 Android 框架工具、**没有 toybox/busybox 替代**(PATH 兜底救不了),且都是 best-effort + 错误处理、优雅降级,不影响抓包。无需也无法改。
  - `hnc_watchdog`:**核心保活循环(让 launcher/dpid 不死)是纯 Go、免疫**(这也是真机上系统没崩的原因);但它的业务动作(`runAction` → `watchdog.sh action`,每周期)和定时任务(`v6_sync.sh`/`stats_sample.sh`/ndpi 启停/脚本运行)用的是**硬编码 `/system/bin/sh` 共 6 处**。`/system/bin` 被卸的那几秒,这些杂活会失败、跳过该周期,过会儿自恢复——非致命,但确属残留 `/system/bin` 依赖。
  - **修复**(`src/dpid/cmd/hnc_watchdog/main.go`):新增 `shellPath()` 帮手——有 `/system/bin/sh` 就用,没有就退到 `binDir + "/sh"`(rc13 预置的 mksh 副本;脚本是 mksh 方言,兜底必须 mksh、不能 busybox ash);**逐调用求值(不缓存)**,因为 `/system/bin` 会运行期来回变。六处 `exec.Command("/system/bin/sh", …)` 全改走 `shellPath()`。
  - [注意] **Go 改动,需 CI 重编 `hnc_watchdog` 二进制**。`go vet` + `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build` 均通过。至此根因 A 在模块层可处理的部分全部做满:rc12(C launcher 自愈)+ rc13/rc15(`/data` 兜底工具)+ rc16(shell guard 去硬编码)+ rc17(Go watchdog 加 sh 兜底)。版本 rc16 → rc17(570117)。

### Fixed (v5.7.0-rc16, 2026-05-24)
- **补上 fallback shell guard 残留的硬编码 `/system/bin/*` 绝对路径(rc13 标注"留作后续"的那处)—— 真机数据定位后确认是最后一块短板**。诊断过程(真机 `mount` / `mountinfo` / `ps etime` / 模块清单):
  - 设备已在 **Magic Mount**(`magic_mount_rs` 元模块,`umount = false`)——不在 OverlayFS;且是 **system-as-root**(`/system/bin` 属根挂载、**不是可被单独 `umount` 的挂载点**),所以"切 Magic Mount / 调 SuSFS try_umount"对这台都不对症(改 SuSFS 纯属冒险削弱隐藏)。
  - "为什么现在才有":内核升到 **6.6 android15 GKI**,新内核**砍了内置自动挂载**,改由用户态元模块挂载;叠加 HNC rc6/rc7 把抓包改成 24h 常驻,于是早期命名空间未就绪的瞬时窗口天天被撞上。
  - 真机日志确认 ENOENT 全部来自 `hnc_dpid_guard.sh` 的**硬编码绝对路径**(`/system/bin/sleep`、`/system/bin/date`),它们**绕过 PATH**,所以 rc13 的 PATH 兜底救不到;且 guard 旧设计是 `ensure_path_or_die`"die-fast 等 watchdog 重启"。当前 boot 是 **C launcher 胜出**(launcher/dpid 稳定在线 3.5h、零 churn),guard 只是 boot 初瞬间跑了一下就被 C launcher 接管杀掉——所以系统当前是好的;但在 **C launcher 落选**(ColorOS fork/TLS 探测失败 → shell guard 成为主监管)的那些 boot 上,这些硬编码路径就会让 guard 反复 ENOENT、wedge,重现"必须重新绑定"。
  - **修复**(`bin/hnc_dpid_guard.sh`):把 `ensure_path_or_die` / `wait_for_clean_env` / `sleep_s` / 主循环心跳 / 锁接管里所有 `/system/bin/sleep`、`/system/bin/date` 绝对路径**改成裸命令**——PATH 已含 `/data/local/hnc/bin`(rc13 预置、`/data` 永不被卸),`/system/bin` 一旦消失自动 fallthrough 到 `/data` 副本,guard **不再 die、继续监管 dpid**;只有连 `/data` 兜底也没有(真·坏)才退出让 watchdog 重开。这把 rc13 标注"留作后续"的 fallback-only 硬编码路径清干净了。
  - 纯 shell 改动,`sh -n` 通过,不用重编任何二进制。[注意] 底层 SukiSU/元模块在运行期动挂载仍是 ROM/隐藏栈行为,模块只能"撞上也不崩";rc13/rc15 的预置 + 本版 guard 加固共同构成这层韧性。版本 rc15 → rc16(570116)。

### Changed (v5.7.0-rc15, 2026-05-24)
- **加固"无挂载模块"对根因 A(SukiSU 运行期卸 `/system/bin`)的韧性 —— 取外部 AI 建议的安全子集**。背景:把根因 A 的问题陈述发给外部 AI 咨询"能否从其他途径绕过",结论是"HNC 这种纯守护模块不该和 OverlayFS 全局 `/system` overlay 同命运"。我对其方案做了安全甄别后落地可安全的部分:
  - **[注意] 否决了它的头号建议(用 `busybox sh -o standalone` 跑常驻脚本)**:实测本仓库常驻脚本(watchdog.sh / hnc_dpid_guard.sh / service.sh 等)**大量使用 `[[ ]]` 和 `(( ))`**,这是 mksh/ksh 方言,**busybox `ash` 不支持**,换解释器会直接把脚本跑崩。解释器**继续用 mksh**(rc13 已把 mksh 复制到 `/data`)。
  - **`provision_fallback_tools` 升级**(`service.sh`):multicall 源**优先用常驻 `/data` 上的 KSU/Magisk busybox**(`/data/adb/ksu/bin/busybox` 等)——它永不被卸、且 applet 比 toybox 全(很多 ROM 的 toybox 不带 `awk`,而我们常驻循环 `awk` 用得很多);system 的 busybox/toybox 作兜底。applet 链接表从 11 个扩到含 `awk rm mkdir mv touch dirname basename stat readlink sort uniq find ln chmod chown id seq pidof ps xargs`,并**按二进制实际支持的 applet 列表(busybox `--list` / toybox 无参)安全建链**——探测不到就只建 toybox/busybox 都必有的核心集,绝不建出"调用即 unknown applet"的死链。
  - **修 `device_detect.sh` 的 PATH 缺口**:它是常驻 daemon 循环(`while true`),但 PATH 此前**漏了 `/data/local/hnc/bin`**(watchdog/iptables/guard 在 rc11/rc13 都补了,就它没补)→ `/system/bin` 被卸时它的裸命令(`awk`/`grep`/`sleep`)仍会 ENOENT。现已补上。
  - **新增空 `skip_mount` 文件**:本模块本就没有 `system/` 文件夹、不替换任何 `/system` 文件,`skip_mount` 显式声明"不参与 systemless 挂载"(KernelSU/Magisk 仅判存在;脚本/sepolicy/webroot 不受影响)。它不能阻止管理器对别的 overlay 做 umount,但让 HNC 明确不进入挂载规划。
  - **根治仍在用户侧**(模块无法自行决定挂载后端):优先把挂载模式从 OverlayFS 切到 **Magic Mount / Hybrid Mount 的 Magic 后端**(HNC 不往 `/system/bin` 放东西 → Magic Mount 下该路径无模块挂载可拆,大概率消除整体消失);或改成只对敏感 app 精准 umount,而非全局关 umount(避免削弱挂载层 root 隐藏)。namespace 隔离(`unshare`+private+bind pin)作为 OverlayFS 用户的实验性增强,暂不默认上。版本 rc14 → rc15(570115)。

### Fixed (v5.7.0-rc14, 2026-05-24)
- **WebUI 假代码审计 — 清掉"看着像真、其实是假数据或空操作"的前端代码**(分支 `webui-fake-code-audit`;全量通读 `webroot/index.html` 13032 行 + 远程 `daemon/hnc_httpd/web/app.js` + 27 个 Go handler)。结论:从 v9 demo 继承的 mock 数据绝大多数已被替换成真实后端源,残留 6 处:
  1. **(HIGH)展开单台设备选模板时静默空操作**(`webroot/index.html` `tpl-pick` 单设备分支)——批量模式走 `batchApply→applyLimitBackend`(真调后端),但**单台展开后选模板只改内存 `DEVICES` 数组 + 弹"已应用模板"成功 toast,从不发 `/api/action rule_set`**,tc/iptables 规则根本没下,下次轮询乐观值被真实数据覆盖、限速静默消失。改为真正 `applyLimitBackend`(两向都 0 走 `clearLimitBackend`)→ `requestForceRefresh` → 成功/失败如实 toast。
  2. **(MED)下拉刷新是假刷新**(`triggerRefresh`)——注释直写"模拟刷新 800ms",`setTimeout(900ms)` 后弹"已刷新设备列表"并只 `renderDeviceList()` 重渲内存数组,**从不向后端拉新数据**。改为 `requestForceRefresh()`(真走 `/api/live`+`/api/devices`)后再 toast。
  3. **(MED)"数据新鲜度"指示器结构性说谎**——后端 `/api/live` 硬编码 `snapshot_age_ms:0`、`snapshot_stale:false`,本地 UI 据此让 `#freshness-line` 永远显示"已更新 · 刚刚",永不过期(本构建后端每次请求都实时读文件、根本没有快照缓存,这个"快照年龄"概念在本分支不存在)。改为基于**客户端最近一次成功轮询的真实时间戳**(`state.lastPollOkAt`)计算新鲜度 + 1s ticker,轮询停滞会真的翻成"数据可能已过期 · 正在重试";后端从 `/api/live` 删掉这两个伪字段(远程 SPA 的消费者本就是死代码,无 DOM)。
  4. **(MED)`/api/metrics` 恒返回全 0 假计数**——`snapshot_age_ms/json_cache_hits/misses/shell_fallback_count/offload_check_count` 全是硬编码 0,设置页诊断面板把它们当真实指标渲染成"snapshot=0 · cache 0/0 · fallback=0"。改为后端诚实返回 `instrumented:false`(本构建实时读文件、无这些计数器),前端显示"实时读取 · 无快照缓存"。
  5. **(MED)候选区硬编码"当前 463 个规则"**(`appsRenderUnmatched` 的 `pending===0` 分支)——把一个写死的数字当作实时规则集大小展示(后端并无该字段可用)。删掉伪造数字,只保留"规则集已覆盖所有抓到的 SNI"的状态说明。
  6. **(MED)`fetchHnIp` 伪造 `192.168.1.1`**——拿不到本机 IP 时回退一个看似可用的假网关地址,远程访问卡片会显示 `https://192.168.1.1:8443` 让用户复制一个根本连不上的地址(函数注释本身写着"不再猜测")。改为返回空 + 卡片显示"无法获取本机 IP · 请确认热点已开启"。
  - 已核非问题(均为诚实实现,不改):设备/DPI/统计/告警/导出全部读真实 `/api/*`;所有控制按钮真调后端且失败如实报错;空状态("暂无数据"/"未启用"/禁用按钮)是诚实降级;模板/SQM 预设是用户配置默认值非假数据;`OUI_DB` 现为空 `{}` 是诚实"未知"回退;`crypto/rand` 仅用于 token/TLS 非伪造指标。纯前端 + Go handler 改动,无需重编 launcher。版本 rc13 → rc14(570114)。

### Added (v5.7.0-rc13, 2026-05-24)
- **/system/bin 卸载韧性(方案一,缓解根因 A)** — SukiSU/ColorOS 运行期会间歇性把 `/system/bin` 从模块脚本的挂载命名空间卸掉,导致常驻 shell(watchdog.sh / iptables_manager.sh)的裸命令 `sleep`/`sh`/... ENOENT 崩(日志:`full_init rc=-1`、`iptables_manager.sh: /system/bin/sleep: No such file`)。
  - `service.sh` 启动时(此刻 `/system` 仍正常)`provision_fallback_tools`:把 `/system/bin/toybox`(或 busybox)复制到 `/data/local/hnc/bin/.hnc_mc`,建 `sleep/head/tail/cat/printf/date/grep/sed/cut/tr/wc` applet 符号链接 + 复制 `mksh` 为 `sh`。`/data` 永不被卸。
  - `watchdog.sh` / `iptables_manager.sh` 的 PATH 追加 `/data/local/hnc/bin`(置于 `/system/bin` 之后,纯 fallback)。`/system/bin` 一旦消失,裸命令自动 fallthrough 到 `/data` 副本,不再崩。
  - **不向仓库提交任何二进制**(从设备现有 toybox 复制;容器无 NDK 无法产出 busybox)。设备若连 toybox 都没有才会退化——极罕见。
  - guard 的硬编码 `/system/bin/*`(fallback-only,rc12 已让 C launcher 为主)留作后续谨慎处理。根治仍建议用户在 SukiSU 管理器关"卸载模块挂载 / 调 Mount Namespace 模式"。版本 rc12 → rc13(570113)。

### Fixed (v5.7.0-rc12, 2026-05-24)
- **C launcher 自愈,堵上"launcher 活着但 dpid 永久没了"的盲区**(`src/launcher/hnc_launcher.c`,补 rc11)。外部审查(GPT)指出残留 P0:rc11 让 launcher 不再因单次外部 SIGTERM(rc=0)放弃,但**crash-loop / 启动见到旧 `dpid_crashflag` 时仍会永久放弃**(`run_supervise_loop` 崩溃超限 → `write_crash_flag()+return 1`;`main` 见 crashflag → `pause()` 死等)→ launcher 进程活着、`hnc_dpid` 子进程永远不被拉起、没人自动恢复,用户必须手动"重新绑定"。
  - 改为**自愈**:① crash-loop 触发 → 写崩溃标志(仅诊断)+ 冷却 `CRASH_COOLDOWN_SEC`(120s)+ 清标志 + 重置计数 + 继续监管,不再 `return 1` 永久退出;② 启动见到旧 crashflag → 冷却 120s + 清标志 + 正常监管,不再 `pause()` 死等用户删文件。被动只读守护进程应当自愈:制造崩溃风暴的瞬时原因(残留 shell guard、/system/bin 暂时蒸发)消退后,dpid 自动恢复。
  - launcher 内部版本 `0.1.0-rc30.12.30 → .31`(保持 CI sanity grep 的 `0.1.0-rc30.12` 前缀)。**需 CI 重编 hnc_launcher 二进制**。版本 rc11 → rc12(570112)。
  - [注意] 根因 A(SukiSU 运行期把 /system/bin 从模块命名空间卸载)仍未根治,建议用户在 SukiSU 管理器调 Umount Modules / Mount Namespace 模式。

### Fixed (v5.7.0-rc11, 2026-05-24)
- **"开机必须点重新绑定 / 抓不到包"**(realme RMX5010 / Android16 / SukiSU,真机日志确诊)。根因有二:
  1. **ColorOS/SukiSU 运行期间间歇性把 `/system/bin/*` 从模块脚本的挂载命名空间移除**(日志反复 `/system/bin/{sleep,head,printf,sh}: No such file or directory`)→ shell guard 的 `get_iface` 用 `cat|head` 取到空 → 误判 iface 变更 → 杀 dpid churn;`sleep` ENOENT → guard `[FATAL]` 退出。
  2. **双监管互杀 dpid**:权威 launcher 是 C launcher(`hnc_launcher`,由 `hnc_watchdog` 保活),但 `dpi_rebind.sh`(重新绑定按钮)却另起一个**竞争的 shell guard** → 两个监管抢 dpid;一个 SIGTERM 掉 dpid,dpid 干净退出 rc=0,**C launcher 把 rc=0 当"人工停止"就放弃监管** → dpid 没人再拉 → 必须再点重新绑定 → 越点越坏。dpid 本身健康(连续跑 8 分钟 `tls=40 dns=1196`)。
  - **修复**:
    - `bin/dpi_rebind.sh`:不再启动 shell guard;改为清崩溃标志(`dpid_crashflag`/`dpid.crashflag`)、杀残留 shell guard/supervisor、只重启 dpid 子进程,让 C launcher 用新 iface 配置重拉(C launcher 缺失才回退 shell guard)。
    - `src/launcher/hnc_launcher.c`:dpid 在 launcher 未关闭(`g_shutdown` 假)时 rc=0 退出 → 当意外退出**重启**而非放弃(断开"必须重新绑定"致命链)。**需 CI 重编 hnc_launcher**。
    - `service.sh`:用 C launcher 时 `pkill` 残留 shell guard / Go supervisor,避免双监管。
    - `bin/hnc_dpid_guard.sh`:`get_iface` 取空(工具 ENOENT)不再触发 rebind(空=探测失败,保留当前 iface)。
  - [注意] 根因是 SukiSU 卸载 /system/bin(root 管理器行为),模块只能"少受伤";建议在 SukiSU 管理器找挂载命名空间设置(umount modules / namespace 模式)。版本 rc10 → rc11(570111)。

### Fixed (v5.7.0-rc10, 2026-05-24)
- **导出下载在本机点了没反应** — 打包是成功的,坏在下载:`下载 zip` 是 `<a href="/api/exports/..">`,在本机 KSU WebUI(`file://`)下会被解析成 `file:///api/exports/..`(指向文件系统而非 http 守护进程),且带不了 loopback 鉴权头 → 点了无效(远程 `:8443` 浏览器正常)。新增 `appsDownloadExport(name,url)`:本机走 `ksu.exec` `cp` 到 `/sdcard/Download/` 并 toast;远程仍用原生 `<a download>`。两处下载入口(打包结果 + 最近导出列表)都改走它。
- **应用解析改用 `/data/system/packages.list`**(`self_attrib.go`)— uid→pkg 主源从 `pm list packages -U` 改为读 root 权威表 `/data/system/packages.list`(含全部已装包、更全更快、不会像 pm 那样偶发漏掉真 app;失败回退 pm)。修复部分真 app 显示「未识别 (pm 未解析)」(如 uid 10347/10111)。注:uid 0(root)/系统服务/隔离进程(99910111)本就无 app,仍显示未识别属正常。HNC 是 root 守护进程,无需也无法申请 QUERY_ALL_PACKAGES。版本 rc9 → rc10(570110)。

### Changed (v5.7.0-rc9, 2026-05-24)
- **过滤系统 app** — 本机的 OEM 系统 app(ColorOS 的 com.oplus/coloros/heytap 等,uid≥10000)此前会被飞轮归类(污染规则库,系统域名是 OEM 遥测、对识别别人设备无用)并塞满「我的应用」列表。
  - **判定**:`pm list packages -s` → 系统包集合(`self_attrib.go:loadSystemPkgs`,随 pkgCache 同 5min TTL 刷新;`IsSystemUID(uid)`)。按 uid 段切不掉这些(它们 uid≥10000),必须用包标志。
  - **飞轮挡**(`candidate.go`):`processCandidates` 折叠时跳过系统 uid → 系统 app 的 apex 不进候选累积器、不被晋级。某 apex 若同时被真实 app 用到,仍在该(非系统)uid 下正常累积。
  - **列表折叠**(`webroot/index.html` `appsRenderList`):`SelfApp.is_system` 为真的 app 折叠进可点开的「系统应用 N 个 ▾」灰显分组(默认收起),真实 app 不再被淹没。
  - `state.go` SelfApp 加 `is_system` 字段。版本 rc8 → rc9(versionCode 570109)。

### Changed (v5.7.0-rc8, 2026-05-24)
- **「未匹配的 SNI」块上移**(`webroot/index.html`,issue #1)——从 应用→我的应用 的整列 app **之后**移到 app 列表**之前**(接口行下方),不用划过几十个 app 才看到。纯 DOM 顺序调整,`appsRenderUnmatched` 按 id 渲染不受影响。

### Fixed (v5.7.0-rc8, 2026-05-24)
- **切热点后飞轮进度清零**(`src/dpid/output/candidate.go` + `auto_expand.go`,issue #2 核心)——切热点会让 supervisor 重启 dpid 2-3 次,而候选累积器是纯内存、每次重启重置;候选要 ≥3 个窗口才晋级,所以**在会切热点的设备上飞轮永远晋级不了**(比"显示清空"更严重的功能性 bug)。
  - 新增 `saveCandidateAccum`/`loadCandidateAccum`:`processCandidates` 每 tick 把 `acc.byApex` 原子写到 `run/candidate_accum.json`;`RunAutoExpander` 启动读回(缺失/损坏=空;>24h 陈旧项丢弃)。窗口数 / uid 集 / `SharedLearned` 跨重启累加 → 飞轮真正能推进到晋级。
  - 显示层的"切热点后 SNI/app 秒级空白"已由 rc7(dpid 保持运行)兜底,几秒自动重建;故本轮不做 dpi_state 回种(Option B)与进程内 rebind(Option C),留待真机验证后按需再加。版本 rc7 → rc8(versionCode 570108)。

### Fixed (v5.7.0-rc7, 2026-05-24)
- **dpid 只在热点开着时才运行(rc6"未上报 self 块"的真正根因)** — 读码 + 用户实测定位:
  - dpid 由三个 launcher 之一拉起,优先级 **C launcher(`hnc_launcher`)→ shell guard(`hnc_dpid_guard.sh`)→ Go supervisor(`hnc_dpid_supervisor`)**。
  - C launcher **不**门控热点(无条件跑 dpid),但它在 ColorOS 上常因 fork/TLS 探测失败被跳过 → 回退到 shell guard 或 Go supervisor;**这两个都只在热点 iface `ready` 时才启动 dpid**(否则只写一次性 waiting 状态、`continue`,从不拉起守护进程)。
  - 后果:热点没开时 dpid 根本没跑 → `dpi_state.json` 没有 self 块(界面显示「dpid 暂未上报 self 块」而非「采样器停止」)→ 自抓取/飞轮永远拿不到数据。而自抓取用的是本机自己的网卡(rmnet/wlan0)+ `/proc/net`,**本不该依赖热点**。
  - **修复**:`hnc_dpid_guard.sh` 与 `cmd/dpid_supervisor/main.go` 改为**无条件常驻拉起 dpid**——热点没就绪时 dpid 走 blind 模式(AP 抓取暂停,但 `main.go:303+` 的自抓取 + 飞轮 goroutine 照常跑),热点一就绪(netlink 事件或 3s 轮询)就自动 kill+rebind 升级成全量 AP 抓取。沿用各自原有的 grace/debounce/netlink 逻辑。C launcher 无需改(本就无条件)。
  - 配合 rc6 的 self-capture 常驻,本机 app 识别现在完全不依赖热点。版本 rc6 → rc7(versionCode 570107)。
  - [注意] 这是 dpid 生命周期核心改动,本容器无法跑安卓验证,需真机确认:热点关时应用 tab 应「运行中」、热点开时 AP 客户端识别仍正常、热点开关切换无重启抖动。

### Changed (v5.7.0-rc6, 2026-05-24)
- **self-capture 改为常驻(默认开)** — 自动识别飞轮(per-uid `/proc/net` 采样 + 自接口 AF_PACKET SNI 抓取)全靠 `run/self_capture.enabled` flag 驱动;此前默认关,用户不手动开「追踪本机应用流量」就永远没数据(界面一直「追踪状态:未就绪 / dpid 暂未上报 self 块」)。
  - `service.sh`(dpid 段)现在每次启动 `[ -f ] || : > "$RUN/self_capture.enabled"`,即默认常驻开;会话内仍可在 WebUI 临时关(删 flag),重启后恢复常驻。dpid 每 5s 读 flag,~5s 内生效。
  - UI:「追踪本机应用流量」卡加「[OK] 常驻(默认开)」标注。
- **诊断说明**:读码确认 dpid 只要在跑就**无条件每 5s** 发布 self 块(`main.go:316-329`,关时 `enabled:false`)。所以若界面显示「dpid 暂未上报 self 块」(self=null,而非「采样器停止」),说明 **dpid 没在正常产出**(崩溃/crash-loop/capture 初始化失败),常驻 flag 救不了——需查 `logs/dpid.log` + `ps | grep hnc_dpid` 定位后端启动问题。

### Added (v5.7.0-rc5, 2026-05-24)
- **客户端识别展示 / 阶段5(上半)** — 设备 tab 现在每个连入热点的设备显示「在用什么 app」。
  - 数据本就存在:dpid 把每个客户端的 SNI 经 `classifyHost`(飞轮规则 + 实体库)分类成 app,写进 `dpi_state.json` 的 `clients[].top_apps`(按 client-key,含 `client_mac`)。
  - 新增 join:`hnc_httpd` `buildDevicesPayload` 调 `dpiAppsByMAC()` 读 `dpi_state.json`,按 MAC 把 `top_apps`(name/category/confidence/count,取前 5)挂到 `/api/devices` 每个设备的新字段 `dpi_apps`(server.go)。
  - 前端:`renderCard`(webroot/index.html)在 IP/MAC 行下渲染「在用 <app> · <app>」徽章,低置信度标 `?`,hover 显示分类 + 命中次数。
  - **纯展示、无新采集**;飞轮训练出的规则与实体库的效果直接体现在客户端识别上。本机 WebUI 已接;远程 SPA(app.js)的设备卡渲染留作后续。

### Changed (v5.7.0-rc4, 2026-05-24)
- **自建实体库扩到 166 条**(`data/entity_db.json`,+45)——重点补**国内 + OEM 共享基础设施**(西方公开库最弱的部分):
  - OEM:OPPO/HeyTap(heytapcs/heytapimage/heytapdownload/heytapmobi)、华为(hicloud/dbankcdn/dbankcloud)——对 ColorOS 设备尤其相关。
  - 国内大 app CDN/云:爱奇艺(qiyipic/iqiyipic/ppsimg/71.am/qy.net)、优酷(ykimg)、网易(126.net/127.net/ydstatic)、知乎(zhimg)、小红书(xhscdn)、拼多多(pddpic)、美团(meituan.net)、大众点评(dpfile)、饿了么(elemecdn)、虎牙(msstatic)、斗鱼(douyucdn.cn)、酷狗(kgimg)、汽车之家(autoimg)、58(58cdn.com.cn)、搜狐(itc.cn)、新浪(sinajs/sinastorage)、字节(toutiaocdn/toutiaoimg)。
  - 统计/广告/SDK:秒针 miaozhen、AdMaster、热云 reyun、Mintegral/rayjump、字节穿山甲 pangle、Unity、AppLovin、Vungle、Cloudflare insights;微软连通性检测(msftconnecttest/msftncsi)。
  - **均为自有整理的事实,未抄取任何第三方数据集**(Tracker Radar 等 CC-BY-NC-SA/GPL 不可再分发);继续排除会单独归属某 app 的 vendor apex(qq.com/oppo.com/iqiyi.com/zhihu.com 等不收)。
  - 纯数据增量:`dpid` 与 `service.sh` 无需改动,`entity_db.json` 的 `version` 升到 `2026-05-24.2`,service.sh 自动热替换 + 备份。版本 rc3 → rc4(versionCode 570104)。

### Added (v5.7.0-rc3, 2026-05-24)
- **自建实体库 / 阶段4** (`data/entity_db.json` + `src/dpid/output/entity.go`) — 121 条 HNC 自有整理的 `apex→{type,entity}`,覆盖全球+国内主流**共享基础设施**(CDN / 云存储 / 统计 / 广告 / 推送 SDK:Akamai/Cloudfront/Fastly、阿里云/腾讯云 myqcloud/百度云/字节 volces、友盟/TalkingData/神策、个推/极光 …)。
  - **license 干净**:全部自有整理,**不含任何第三方数据集**。明确放弃 DuckDuckGo Tracker Radar —— 它是 CC-BY-NC-SA(非商用 + 传染性 ShareAlike),打进公开模块会把整个模块拖成 NC-SA,法律上不可行。
  - **用途**:候选飞轮(走法2)的冷启动先验。`classifyTier` 在 uid 基数累积出来之前,凭实体库即可把 CDN/统计类 apex 首次出现就判为"共享",**不会被误归**到第一个命中它的 uid。
  - dpid 每 tick 读 `etc/entity_db.json`(缺失/损坏=空,绝不致命);`dpi_state` 加 `entity_db_size` 诊断;应用→设置 候选区显示"实体库 N 条已加载"。

### Internals (v5.7.0-rc3, 2026-05-24)
- `service.sh` 软装 `entity_db.json` 到 `etc/`,并按 `version` 字段升级(带 `.bak` 备份,保留用户编辑),与 `dpi_rules.json` 同范式。版本 rc2 → rc3(versionCode 570103)。

### Added (v5.7.0-rc2, 2026-05-23)
- **WebUI 候选审批 / 走法2 收尾** — 把"未匹配 SNI 候选审批"卡从"规划中"做成可用界面。应用→设置:
  - **自动晋级开关** (`/api/self/auto_promote/toggle` → `run/auto_promote.enabled`):开=HIGH 自动晋级写规则;关=影子模式(只统计,但仍可手动 promote)。
  - **候选队列** (`appsRenderCandidates` 读 `self.candidate_samples[]`):分「已晋级(可撤销)/ 待审(HIGH·MED)/ 共享(自动排除)」三组。
  - **一键 promote**(`candidate_promote` 动作)→ 写 `etc/candidate_decisions.json`;dpid 每 tick 读取,对该 apex **强制晋级**(按内核 uid 归到对应 app,`source=manual_promoted`,confidence=medium),**影子模式下也生效**。
  - **拒绝/撤销**(`candidate_reject` 动作)→ 追加进 `etc/auto_expand_blocklist.json`;dpid 已每 tick 热加载 → 该 apex 判为共享,永不归个人,且**自纠撤销**任何既有晋级。

### Changed (v5.7.0-rc2, 2026-05-23)
- dpid 候选累积器:MED 档也进 `candidate_samples`(供人工审队列),样例上限 12 → 40;`buildPromotedRule` 带 `source`(auto/manual)+ 对应 confidence/命名。

### Internals (v5.7.0-rc2, 2026-05-23)
- hnc_httpd 新增 `action_candidate.go`(promote/reject,走队列化 `/api/action`,域名正则校验 + 原子 tmp+rename,仿 `action_device_rename.go`)+ `apiAutoPromoteToggle`;`/api/self` 响应加 `auto_promote_enabled`。版本 rc1 → rc2(versionCode 570102)。

### Added (v5.7.0-rc1, 2026-05-23)
- **自动识别飞轮 / 走法2** (`src/dpid/output/candidate.go` 新增) — 给"全新 apex"(不匹配任何规则的域名)自动建规则。以内核 uid 为 ground truth,按 **uid 独占性 + 持续性** 给候选 apex 分档:
  - **HIGH** (单 uid + ≥3 窗口 & ≥6 次 + 非共享) → 自动归到该 uid 的应用 (用 live PackageManager label 命名)
  - **SHARED** (静态黑名单 / ≥3 个 uid / 学习到的共享) → 永不归个人 (治 CDN/统计域名误标)
  - **MED/LOW** → 证据不足或 2 uid 模糊,不动
  - **影子模式默认开**:累积+分档一直跑并写进 `dpi_state` (`candidate_pending/high/shared/promoted`),但**仅当 `auto_promote.enabled` 存在时才真写规则** (`_auto_promoted.json`)
  - **自纠**:已晋级 apex 之后又被第 2 个 uid 命中 → 自动撤销 + 标记学习共享,不再晋级
  - 只标注不动作、限量、原子写;应用 tab 状态行显示候选统计
- **真实系统应用名** (`tools/applabel/AppLabel.java` + `src/dpid/appmeta/pmlabels.go`) — 用 `app_process` 跑极小 dex 调 `PackageManager.getApplicationLabel()`,拿系统本地化名 (覆盖用户自装 / OEM 系统 / 分包 APK,不止 curated 的 ~200 条)。解析顺序:用户覆盖 → live PM label → curated → prettyFallback。失败 (无 app_process / SELinux 拦) 自动回退,绝不 panic。CI 新增 d8 编 dex 步骤。`dpi_state` 加 `app_label_source`/`live_label_count` 诊断。

### Changed (v5.7.0-rc1, 2026-05-23)
- **底栏导航 6 → 4**:设备 / 应用 / 分析 / 设置。"统计 + DPI" 合并成"分析"页顶部段控;"日志"并入"设置"子页。
- 应用 tab 优先用后端 `display_name` (放弃前端 21 条小字典),徽标取真实名首字 (中文优先)。

### Fixed (v5.7.0-rc1, 2026-05-23)
- **应用 tab 本机看不到数据**:`appsLoad`/toggle/export 等 7 处用裸 `fetch('/api/...')`,在 KSU `file://` 下 404 → 改走 `apiGet`/新增 `apiPostJSON` 的 ksu.exec 桥接,本机现可见 M1/M2 (per-uid 字节 + 应用名)。
- **远程面板 (`:8443`) 配对死循环**:未配对时直接进 dashboard 但所有 `/api/*` 返回 401,用户卡在"加载失败"到不了配对页。`app.js` 在中心 `fetchWithTimeout` 拦 401 → 自动跳 `/pair` (守卫防循环),并把 我的应用/导出 tab 的裸 fetch 也并入。

### Internals (v5.7.0-rc1, 2026-05-23)
- 建立**版本/更新日志规范**:每次更新 bump `module.prop` version (`-rcN`) + versionCode,并同步写 `CHANGELOG.md` 与应用内 `webroot/changelog.html`。本轮版本号从一直停滞的 `v5.7.0-m2` 推进到 `v5.7.0-rc1` (versionCode 570101)。

### Added (v5.7.0-m2, 2026-05-22)
- **app metadata 子系统** (`src/dpid/appmeta/` 新包) — 把 `com.tencent.mobileqq` 显示成 `QQ`、`com.ss.android.ugc.aweme` → `抖音` 等
  - 策划静态 label map: ~180 个最热门 app (腾讯 / 字节 / 阿里 / 米哈游 / 网易 / 银行 / VPN / 系统 app / 全球 app / AI 助手 ...)
  - 用户覆盖文件 `/data/local/hnc/etc/app_labels.json` 可热加载 (mtime stat 触发重读, ~5s 内生效, dpid 无需重启)
  - 兜底:`prettyFallback(pkg)` 把 `com.example.foo` 变 `Foo`
  - 零依赖,纯 map lookup,**任何 Android 设备 100% 工作**(不依赖 aapt/aapt2/APK 解析)
- `output.SelfApp` 新增字段 `display_name`
- `output.AppMetaResolver` 接口 + `SetAppMetaResolver` 方法,避免 output→appmeta 反向依赖
- Snapshot 中按 pkg 查 display name,每次都重算所以 override 文件改动会立刻生效

### Design choices (v5.7.0-m2)
- **不解析 APK** — 该方案在 spike 中被否决:此设备无 aapt/aapt2,APK 资源被严重混淆 (QQ 的 `r/i/eug.xml` 这种短名),AXML/ARSC parser 在混淆/分包/locale 边缘容易出错
- **不抓 icon** — 留给 M6 UI 重做用 "2 字母 + 哈希色块" 方案 (跟 hnc_ultimate_v2 设计稿一致)
- **不调 dumpsys** — dumpsys 输出含 labelRes ID 但要 ARSC 解析才有人话, 而且 grep 上下文易误匹配
- 策划 label 库放 `labels.go` 而非 JSON, 编译期 embed, 避免 runtime file IO 失败模式

### Validation (v5.7.0-m2 spike)
Ling 设备实测确认:
- `which aapt aapt2` 都返回空 → 不能依赖外部工具
- `cmd package --help` "Unknown command" → cmd 接口不稳
- `pm path com.tencent.mobileqq` 工作,base.apk 路径可拿到 → 但**用不到了**
- `dumpsys package <pkg>` 不直接给 label → 兜底也走不通
- 结论:策划 label map 是唯一兼容 100% 的路

### Added (v5.7.0-m1, 2026-05-22)
- **per-uid 字节统计子系统** (`src/dpid/bytestats/` 新包)
  - eBPF backend: 直接 bpf(2) syscall 读 `/sys/fs/bpf/netd_shared/map_netd_app_uid_stats_map` (Android 12+ 标配), raw syscall 实现 ~200 行不依赖第三方库, 实时零拷贝
  - dumpsys backend: 解 `dumpsys netstats detail` 文本输出做兜底, 4 秒 rate-limit 防止 fork 风暴
  - NoneSampler: 两个 backend 都不可用时的零数据降级, dpid 不崩
  - `Detect()` 启动时按 eBPF→dumpsys→none 顺序探测, log 一次结果
- `output.SelfApp` 新增字段: `rx_bytes` / `tx_bytes` (累计) + `rx_bytes_delta` / `tx_bytes_delta` (上次 sample 差值) + `byte_sampler_updated_at` (unix s)
- `output.SelfState` 新增字段: `byte_sampler_source` (`ebpf` | `dumpsys` | `none`)
- `output.SelfAttribAggregator.RecordBytes()` 方法: 每 5s tick, 维护 curr/prev counter, Snapshot 算 delta (underflow-safe clamp)
- `cmd/dpid/main.go` 加 `runByteSampler` goroutine, source="none" 时直接 return 不空转

### Internals (v5.7.0-m1)
- bytestats 包刻意不依赖 cilium/ebpf, raw bpf() syscall 实现自包含, 保持 go.mod 干净
- `output.ByteSample` 在 output 包内定义 (而非从 bytestats import), 避免反向依赖
- cmd/dpid 做翻译层 (bytestats.ByteCounts → output.ByteSample)

### Validation (v5.7.0-m1 spike)
Ling 设备实测确认 (Realme RMX5010, Android 16, SukiSU kernel 6.6.102):
- `/sys/fs/bpf/netd_shared/map_netd_app_uid_stats_map` 存在 mode `0060` owner root:net_bw_acct
- SELinux Enforcing 但 `su:s0` 能 open (DAC + MAC 都过)
- `dumpsys netstats detail` 输出格式跟 parser regex 完美对齐
- apexdata 文件存在但不用 (eBPF 同源数据但实时)

---

### [5.7.0 早期立项里程碑归档]

**主题:从"极客仪表盘"到"普通人能用的工具"。**

v5.7 是 HNC 历史上第一次产品定位升级 —— 不再只是给极客看的运维仪表盘,而是任何 Android 用户都能直接看懂的网络管理工具。

### 路线图(milestone)

| M | 名称 | 状态 | 工期 |
|---|---|---|---|
| M1 | per-uid 字节统计 | [WIP] 研究中 | 2-3 天 |
| M2 | app metadata (icon + display name) | 待定 | 1 天 |
| M3 | 时间序列存储 (5-min 桶, 30 天保留) | 待定 | 1-2 天 |
| M4 | 事件流 (auto-expand / daemon / device 事件) | 待定 | 1 天 |
| M5 | RESTful API 契约层 (`/apps`, `/devices`, etc) | 待定 | 2-3 天 |
| M6 | apps tab UI 重做 (基于 hnc_ultimate_v2 视觉) | 待定 | 1-2 天 |
| M7 | 其他 tab (devices/traffic/logs/settings) UI 重做 | 待定 | 2-3 天 |
| M8 | 文档 + 测试 + 性能 | 待定 | 1 天 |
| M9 | v5.7.0 stable 发布 | 待定 | 0.5 天 |

**预计完成日期**:M1+M6 先做 (3-4 天能看到"形状"),整体 7-10 个开发日。

---

## [5.6.0] — 2026-05-22 (本日发布)

**主题:看见自己设备的网络流量。**

实现 HNC 第一次把"自身设备上的 app 在访问什么"这件事做成端到端可见的产品。从 KSU 内核模块视角,通过 AF_PACKET 抓自己设备的网络流量,提取 SNI,跟 /proc/net 的 uid 关联,最后在 WebUI 上让用户看见。

### Added
- **rc1**: self-iface AF_PACKET 捕获子系统 (`cmd/dpid/self_capture.go` ~250 行)
  - 30s reconciler goroutine 重扫 self-eligible 接口 (rmnet/wlan0 等)
  - 受 `/data/local/hnc/run/self_capture.enabled` flag 文件控制
  - TLS ClientHello → LookupUID → RecordSNI 链路打通
- **rc2**: 走法 1 子域自动扩展 (`output/auto_expand.go` ~380 行)
  - 三重证据:apex 共享 + uid hit 计数 ≥10 + 不在 blocklist
  - 输出到 `/data/local/hnc/etc/dpi_rules.d/_auto_expanded.json`
  - 独立 flag `/data/local/hnc/run/auto_expand.enabled` (跟 self_capture 分开)
  - 初始 blocklist ~50 条 (Cloudflare/AWS/akamai/各种 analytics)
  - `SelfAttribAggregator` 加 `ObserveSNI` / `HitCount` / `PkgForUID` / `drainUnmatchedSNIs` 方法
- **rc3**: VPN tun 接口加入 self capture 候选 (Clash/WireGuard/Tailscale)
  - `self_iface.go` 把 tun/vpn/wg/tailscale 从 negative 挪到 positive
- **rc6**: WebUI 应用 tab hero 增加 "SNI 抓取" 计数
- **rc6**: 每个 app card 的规则 pill 显示 hit count,≥10 时变绿 + [OK]
- **rc6**: WebUI 设置页加 auto-expand toggle (rc7 接通后端)
- **rc7**: 未匹配 SNI 候选块显示 (我的应用子页底部)
  - pending=0 显示 "[OK] 规则集已覆盖" 解释性零状态
  - pending>0 显示 sample 候选 + [注意] 计数
- **rc7**: httpd `POST /api/self/auto_expand/toggle` endpoint
  - 重构 `flipFlagFile` shared helper 给将来 toggle 类 endpoint 复用

### Fixed
- **rc3**: parser 链路层假设修复 (Qualcomm rmnet 是 ARPHRD_RAWIP=519, 不是以太帧)
  - 加 `parseRawIPPacket()` 跳过 14 字节以太头, 按 IP version 直接 dispatch
  - rawsocket.go Open 时读 `/sys/class/net/$iface/type` 存 Handle.linkType
- **rc4**: BPF 滤波器链路层修复 (rc3 之后实测 packets 仍 0)
  - 根因:kernel BPF 内核态按以太帧偏移读 IP 头中段当 etherType, 全部 silent reject
  - 加 `BuildFilterRawIP()` ~130 行, 所有偏移 -14, 入口用 IP version dispatch
  - Open 时按 linkType 选 filter

### Changed
- `SelfAttribAggregator.rulesByUID` 从 `map[int]map[string]struct{}` 升级为 `map[int]map[string]int` (counter, 供 auto-expand evidence #2 使用)
- `SelfApp.TopRules` 排序从字母序改为 hit count 降序 (WebUI 关心"最常用规则")

### Internals
- **rc5**: 可观测性导出 (auto-expand 调试盲区)
  - 新字段 `SelfApp.rule_hit_counts` (map: ruleID → 次数)
  - 新字段 `SelfState.unmatched_snis_pending` (队列大小)
  - 新字段 `SelfState.unmatched_sni_samples` (字典序前 20)
- **rc5**: auto-expander goroutine 入口加无条件启动日志
- **rc6**: `flipFlagFile` shared helper, 为 v5.7 toggle 基础设施铺路

### 产品价值校正(实测发现)
rc4 后实测显示:**整个 self-capture 子系统全栈工作**(rmnet/tun 抓 SNI, uid 归因准, kuaishou hit=12 跨阈值),但 `_auto_expanded.json` 始终不生成。诊断后(rc5 导出 unmatched 队列状态):**463 个规则 apex 已经覆盖所有看到的 SNI**,unmatched 队列长期为空。

**结论:v5.6 真正的产品价值是"让用户看见",不是"自动加规则"。** auto-expand 功能技术完整但实际很少触发(这是符合预期的状态,在 UI 上以绿色 [OK] 状态显式展示给用户)。

---

## [5.5.0] — 2026-05-21

**主题:watchdog 真正成为 supervisor。**

v5.5 主线本来是 self_attrib 采样基础设施 + WebUI 应用 tab 骨架,但 rc1 部署后碰到一系列 watchdog 问题, rc3-rc6 几乎全在修 supervisor 的 bug, 让整个 daemon 拓扑真正做到"死了就自动起回来"。

### Added
- `SelfAttribAggregator` (`/proc/net` 采样器, uid→pkg 缓存)
- `DiscoverSelfCandidates` (self-eligible iface 选择器)
- WebUI 应用 tab 骨架 (3 子页: 我的应用 / 导出 / 设置)
- ARCHITECTURE.md 第 11 章 (v5.5+ 自身流量识别与规则闭环设计, 含走法 1 + 走法 2 hybrid 设计)
- 6 个 self 相关 API endpoint (`/api/self`, `/api/self/toggle`, `/api/self/ifaces`, `/api/self/attrib`, `/api/export`)

### Fixed
- **rc3**: ColorOS Go fork EPERM (spawnDaemon 去 Setsid)
- **rc4**: rc3 漏的同一坑 (ensureNDPIRunning 也去 Setsid)
- **rc5**: `watchdog.sh` EXIT trap 误报刷屏
  - 根因 (Ling 用 SIGQUIT goroutine dump 定位): action 子进程 case 后 `exit $?` 干净退出时, 全脚本 trap 误以为主循环崩了
  - 修:action 分发块入口加 `WDG_CLEAN_EXIT=1` 让 trap 在 action 模式 noop
- **rc6**: watchdog 自动重启 httpd 失效 (诊断鸣谢另一个 Claude 窗口)
  - 根因:`httpdDaemon().binPath` 写成 `binDir+"/hnc_httpd"` 但实际装在 `/daemon/hnc_httpd/hnc_httpd`
  - 错配导致 ensureDaemonRunning 走 "binary missing, silently skip" 分支, 永远不重启
- **rc6**: hnc_launcher 没人监督 (顺手补)
  - 加 `launcherDaemon()` spec, 加 supervision 块 (放在 dpid 之前, 因为 dpid short-circuit 依赖 launcher 活)

### Internals
- 整个 daemon 拓扑变成自洽自愈:
  ```
  hnc_watchdog (Go, 监督全部)
     ├─→ hotspotd     ← watchdog 直管
     ├─→ hnc_httpd    ← watchdog 直管 (rc6 修)
     ├─→ hnc_launcher ← watchdog 直管 (rc6 新增)
     │      └─→ hnc_dpid    ← launcher 自治 (rc3 引入)
  ```

### Removed
- `keepalive.sh` 兜底脚本 (rc6 之后多余, 留着无害但建议删)

---

## [v5.3.x] — 2025 年若干月 (历史)

详见 git log 和 ARCHITECTURE.md 第 3 章 "3 套 fallback 的历史原因"。简要:

- v5.3.0 nDPI 集成
- v5.3.x rcN ColorOS / SukiSU / kernel 6.6 平台适配的一连串补丁
- 引入 hnc_launcher (C) 绕过 Go fork EPERM (rc30.12 起)
- 引入 dpid_supervisor 然后又被 launcher 取代

## [v5.2.x] — 更早

详见 git log。主要是 nDPI/L3 规则系统、Hotspot Network Control 的核心 hotspotd + watchdog 主体, 以及 KSU 模块化打包。

---

## 维护规范

### 新 PR / commit 必须更新本文件

每个改动同 commit 在 `[Unreleased]` 下增加条目,**不要等到发版才补**。发版时把 `[Unreleased]` 下的内容挪到对应版本号下,加日期。

### 分类原则

- **Added**: 用户能感知的新功能 / 新 API endpoint / 新字段
- **Changed**: 现有功能改了行为 (即使是改善, 比如默认值变化、性能提升)
- **Fixed**: 是 bug 修复, 用户原来碰到过现在不再碰到
- **Internals**: 重构、加日志、改文档、加测试 — 不影响用户感知

模糊时优先 Internals,以保持其他三类 ("用户语言") 的纯净。

### 实测发现单独记录

像 v5.6 那种"做完发现产品假设跟现实不符"的真实数据校正,放在版本块底部独立段落 ("产品价值校正"),不混到 Added/Fixed/Changed 里。这种诚实的记录对维护者(包括将来的自己)价值很高。

### 致谢

bug 诊断如果是另一个 Claude 窗口 / GPT / 用户自己关键定位的,在条目里写明 "(诊断鸣谢: XXX)"。这不是客套, 是工程实践,**让未来排查类似问题的人知道哪些智能体在这类问题上有过经验**。
