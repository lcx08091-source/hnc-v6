# HNC v6.3.0 开发与验收记录

## RC4 · 当前小区与撤销结果

以 `dev@760237bd` 为基线。工作分支 `codex/radio-rc4`，目标 `v6.3.0-rc.4`（`6029304`）。稳定通道不变。参见[真机流程和恢复](ANDROID-v6.3.0.md)、[系统能力](../COMPATIBILITY.md)和[接口](API.md#本机功能-v630-rc4)。

| 情况 | 本轮处理 | 验证边界 |
|---|---|---|
| GT7 Pro 的 5G 注册与服务标志冲突 | 在数据连接、注册、分组数据域、服务频点、PCI、间隔及频段独立符合时接受已复现的标志组合。换卡或同频换 PCI 也要重新测量 | 用户 V7.3.1 与 V7.4 回执。候选包需真机复测 |
| 5G 原锁只有回执 | 仅允许本机当前小区短试，要求单独确认。试用写入前后复核，撤销前必须再匹配目标。两次只回执时保留提醒 | 独立脚本 V7.4 确认两类目标。不能确认解锁或持续驻留 |
| 撤销后服务重启丢失警示 | 原恢复文件原子替换为无目标的本机提醒，本机独立核对后才可关闭 | Go 故障注入与浏览器联调，包含旧凭据、迟到回执和重复点击 |
| 撤销回执丢失后恢复记录长期滞留 | 自动复核用尽且仅回执原状态两读一致时，可在独立核对解除后本机结束。关停前复读，不发命令。正常试用和已知残留不能使用此入口 | 模拟失去回执后跨服务重启复现，另测旧凭据、通话、换卡、第二次 GET 改变及远程拒绝 |
| 回滚反复停掉本机核对界面 | 未处理记录存在时，保留正常监听的原版 HTTP 服务。显式暂停先检查本机健康，真正停机后仍需恢复核验 | 旧实现中守护程序可用与缺失两种自动回滚、手动暂停均复现。修复后用 Dash 和 BusyBox ash 隔离通过 |
| 试用期间外部工具接管 | 发送前在同一客户端再查策略。见到其他目标后不因原数值再次出现而恢复写权限 | 隔离内核中模拟基带及 Go 时序测试，不代表真实调制解调器 |
| 系统选网被其他工具接管 | 仅在还原读回时识别同一频段的合法多频点表。发现被替换后，即使重启时目标又相同也不再写入。试用与原表范围不变 | `TestRadioRangeMultiChannelReplacement` 覆盖撤销前后两种接管时机 |
| 外部恢复确认遇到来电或读回中断 | 改为允许主动只读复核，需重新勾选确认。仅靠刷新不重发命令。短期保留已停止本机恢复的结果 | `TestRadioExternalRecoveryInterrupted` 与 WebUI 交互测试 |
| 4G 单频点 | 按系统选网表判断可恢复性。对超宽表、部分高通缺少其他已允许制式与 DCS1800 回写风险给出原因 | [Android 接口](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-16.0.0_r1/radio/aidl/android/hardware/radio/network/IRadioNetwork.aidl)和[社区兼容记录](https://github.com/btsearch/bunnylock/blob/016d3404dd97572c0d77e31bc719347025da9390/modem/src/main/java/dev/ririxi/bunnylock/backend/HalLocks.kt)。GT7 Pro 原表超宽，未试写 |
| Apple 更新公告 | 仅本机面板依据已有系统标签合并提示，不发起探测、不读取系统版本、不向设备推送 | [Apple 公告](https://support.apple.com/en-us/150283)与 [CVE 记录](https://www.cve.org/CVERecord?id=CVE-2026-114015)。实际安装状态由设备所有者确认 |


**上网卡复查**　旧实现把换卡判定放在移动数据制式读取成功的分支。使用同一组换卡输入，正常读取时报告 `CHANGED`，制式未知、超时或拒绝时却报告 `VOLATILE`。四种情况原先都会停止写入。现在先确认上网卡绑定，四种情况统一返回 `CHANGED`。读取时限保持不变。

**接收队列恢复**　一次长测进入第 3 轮后，在关闭性能模式时出现恢复命令计时到期、状态却立即变成关闭的现象。定向测试复现了旧定时任务在开关操作释放锁后立即重试的问题。控制器现在先消费开关操作发出的通知，按原有间隔安排下一次恢复。`TestHotspotPerfStaleTickAfterDisable` 验证第 14 秒仍有恢复记录，并在第 15 秒核对两条原队列。长期测试的状态和资源断言保持不变。

**封锁和解封的关联修复**　完整网络回归中发现脚本可能在内核和配置提交之间中断。注入停顿后，两个协议栈均有规则，保存的名单仍为空，普通规则重放不会主动移除这种残留。RC4 仅针对受影响设备按当前持久意图校正，保留网关、接口、地址归属与双栈检查，页面区分请求中断和实际读回。没有新增后台轮询。

**单独 4G 频点的边界**　查阅了 Android [11 HIDL](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-11.0.0_r1/radio/1.1/types.hal)、[13](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-13.0.0_r1/radio/aidl/android/hardware/radio/network/RadioAccessSpecifier.aidl)、[16](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-16.0.0_r1/radio/aidl/android/hardware/radio/network/RadioAccessSpecifier.aidl)、[17 AIDL](https://android.googlesource.com/platform/hardware/interfaces/+/refs/tags/android-17.0.0_r1/radio/aidl/android/hardware/radio/network/RadioAccessSpecifier.aidl) 的规范。单个指定项最多 8 个频段，信道数另计。设置范围会影响基带后台搜索。可完整还原的表才提供单 EARFCN，其他制式随原表保留。GT7 Pro 两行超限，未找到可证明无损的拆行、合并或清空替代办法。当前[高通 LTE 组合接口](https://github.com/btsearch/bunnylock/blob/016d3404dd97572c0d77e31bc719347025da9390/modem/src/main/java/dev/ririxi/bunnylock/backend/qualcomm/Qualcomm.kt)以频点和 PCI 为一组。不能假定 0 或特殊数值是通配符。

## RC3 · 选频段和本次读数

基线 `dev@7b9d20b0`，工作分支 `codex/radio-rc3`。Dev 目标 `v6.3.0-rc.3`（`6029303`）。用户报告 GT7 Pro 已成功切换 4G / 5G，未提供频段试用与还原回执。当前环境没有这台手机。保留 RC2 的选网通道和单一恢复记录，不凭硬件清单或成功回执授予小区解锁能力。

| 用户遇到的问题 | 实现与检查 | 阶段证据 |
|---|---|---|
| 单一制式时列表消失 | `7d753bad` 保持数组类型。按读回宽度与频段生成频点和 SCS 候选，单独核对草稿 | 旧版 Go 回执中另一制式为 null，修复后为 []。替身与编码器、浏览器联调 |
| 试用到期恰好刷新 | 显式区分 busy，保留最近回执。旧票据不能清除新票据。记录丢失时拒绝延长 | 用可控时间和模拟 150 ms 读回延迟复现。核对用户偏好、高通和系统选网路径，不重发写入 |
| 试用后立即恢复、延长或保留遇忙 | 成功读回作为首次连接样本，复用原来的定时器。到期、失败和重启仍优先恢复。遇到明确的忙回执，页面只重查记录 | 在 d7fbd8ec 实时测试中首次延长收到 409。加入 350 毫秒读卡延迟和 150 毫秒点击间隔，分别复现高通和 Android 系统选网的恢复、延长冲突。补测切换偏好及首次断网 |
| 不清楚点哪些按钮 | `2de7716d` 和 `e3843d4b` 把两卡角色、保留清单、核对、试用、还原分开 | 320 像素触屏，真实 Chromium 与 Go 处理器，Android 与调制解调器为替身 |
| 想先看本卡频段 | `f791d9cb` 一次按卡绑定的 NAS 读数，核对前后权限、UIM 与路由。手选路径不读射频 | JVM 权限与拓扑替身，隔离 Linux 6.12.117 的真实 QRTR 和模拟基带。观测过程未发出设置命令。真机待验 |

本版未改变限速、弱网、统计口径和 DPI 识别内容。数据文件仅同步候选版本标识。真机按[手机指南](ANDROID-v6.3.0.md)分开记录读回、驻留、还原及另一卡结果。

### RC3 交付复核

- 程序提交 `33495b03975385d5f3e6b78b9295c136d7140d34`。[GitHub 构建](https://github.com/lcx08091-source/hnc-v6/actions/runs/51760858701) · [Dev 预发布](https://github.com/lcx08091-source/hnc-v6/releases/tag/v6.3.0-rc.3) · [手机图解](RADIO-v6.3.0-rc3.md)。升级清单 `dev/update-dev.json` 指向 `6029303`。在写入本记录时，正式版与正式清单均为 v6.2.0。后续文档提交不改变包内程序。
- [AOSP KVM 验证](https://github.com/lcx08091-source/hnc-v6/actions/runs/51765536140) 使用下载的 ARM64 ZIP 中的 DEX 和 38 个 WebUI 文件，Go 以同一产品源码编译为模拟器架构。API 29、30 只验证读取与拒绝写入。API 31–37.2 的 8 组镜像做了虚拟卡试切与自动恢复，并复原定位开关。API 36、37.2 另测浏览器操作。API 31–35 模拟器原生选网成功路径跳过，仍核对未开放写入。
- Linux 宿主 `go vet` 和 `go test -mod=readonly -race -timeout 35m -count=1 -shuffle=6300120 -v ./...`。主程序最终 1,997 项通过。dpid 838 项通过，另有设备发现 1 项跳过。Shell 2,441 项通过，同一依赖的场景跳过。在隔离 Linux 6.12.117 来宾单独运行设备发现通过。另在真实 QRTR 与协议替身中验证订阅变化、拒写、写后读回和还原。
- 实时 `30m0.577449555s` 的模拟基带试用只下发了试用和还原两次设置。中途未靠 WebUI 轮询，禁止二次延长及重放。Chromium 与 Go 的 17 组契约全部通过。另用预发布 ZIP 重验蜂窝契约、5 种界面样式的深浅色、横屏和本机命令桥。
- 两个 ABI 的发布包都核对了 SHA-256、文件清单、版本、DEX、WebUI、ELF、DPI 和安装脚本。临时安装目录验证拒绝错误架构与保留通道。迁移覆盖旧版逐级升级、退回 6.2.0、重复回退和卸载。未刷入用户手机。
- 初次并发测试中，旧候选 `d7fbd8ec` 的 5 个限速脚本用例超出 6 秒。隔离原测试 58/58，最终整包的 5 个原用例逐一通过。最终提交首次后端竞态套件有一项 DNS 计时失败，32 次均值 1.996224 ms。保留原上限 500 µs，错开编译后同种子完整执行为 405.036 µs，断网及恢复断言通过。普通编译 19.752 µs。竞态插桩下另测仍有慢样本，未认定单一原因。未调整测试门槛。
- **真机待验项目**包括 GT7 Pro 等机型的频段、频点与 PCI 锁定，失联后的配置和实际驻留，另一张卡的状态，以及厂商 WebView 和模块管理器兼容性。步骤见[真机指南](ANDROID-v6.3.0.md)。高通不给明确原锁状态时不试写该类小区锁。没有给天玑增加未经设备核实的 AT 写入。

| GitHub 产物 | 字节 | SHA-256 |
|---|---:|---|
| [HNC-v6_3_0-rc_3-arm64.zip](https://github.com/lcx08091-source/hnc-v6/releases/download/v6.3.0-rc.3/HNC-v6_3_0-rc_3-arm64.zip) | 14769051 | `d92b1ed7036b773f44a4dd1c3720afaa65f9ff043f65ff55cbc1425d28783d3a` |
| [HNC-v6_3_0-rc_3-armv7.zip](https://github.com/lcx08091-source/hnc-v6/releases/download/v6.3.0-rc.3/HNC-v6_3_0-rc_3-armv7.zip) | 15567308 | `419a6cf00c70527947a1ec3b2c3d9bb6d9470aad9b893de8ee6c8113828d1160` |
| [dpi-rules.zip](https://github.com/lcx08091-source/hnc-v6/releases/download/v6.3.0-rc.3/dpi-rules.zip) | 46986 | `19fd798daaee6d181c00d396db02e62b10dd36c92ca23f892ceac99c05339ba0` |

## RC2 · 按卡试用与恢复

上一候选为 `v6.3.0-rc.2`（`6029302`）。起点为 RC1 `545a5344` 之后的蜂窝分支 `56f7f933`。`d29e9a97` 引入主线已有的重启、告警、设备和路由修复。所有候选变更面向 Dev。正式 OTA 仍使用 `main/update.json`，下载包可用后再更新 Dev 清单。

| 需求 | 实现、缺陷与回归证据 | 验收边界 |
|---|---|---|
| 按卡选择 | `6b854b10`、`824a1ca3` 的 RadioCards 和 Go 桥将角色显示与选卡分开。GT7 Pro 旧脚本的 `DIFFER` 只说明活动、默认不一致。实际定向依据为槽位和订阅双向核对，接受 LTE_CA 的等价表示 | JVM 替身、Go 竞态、KVM 只读和下述独立虚拟卡试切。用户旧脚本的成功切换只代表旧脚本在该次环境中的表现 |
| 恢复 | `e7a30352`、`e60580e4`、`02f05262` 将回读与维护退出衔接。修复配置导入中断后无法独立恢复及子进程晚于所有者退出的问题。`cc88afd9` 修复写前 GET 失败可能误撤销相同外部设置 | Linux 杀进程、真实恢复文件与替身测试。通话、重启、失联、掉电持久性待手机确认 |
| 高通与系统选网 | `93e05c6f`、`fe06dd71`、`07a064d6`、`95c9c62e`、`7f30b839`、`ed4ae63a`。核对 UIM、可用的 DDS、原始掩码或系统原表。旧 DSD 缺少切换类型时不强推默认卡。高通仅请求临时频段变更，明确恢复仍然必要 | 隔离 Linux 6.12.117 来宾的真实 QRTR 与模拟服务端验证消息、GET/SET 不对称、丢回执与恢复。无物理射频，未实测联发科专用接口 |
| UI 和 API | `0945b059`、`a167f890`、`fcca31d8`。修复空频段组、试用中刷新、仅允许 NR 的卡和多卡同时显示两个确认。请求通过标准 API，KSU 参数通过管道传递 | Chromium 触控、真实 Go 处理器与替身电话服务。需验证管理器自带 WebView |
| IPv6 规则归属 | 修复管道末端成功掩盖上游解析失败，导致把旧分类器和 MARK 当成已撤销的问题。用 `sh test/run_all.sh unit/test_v6_sync_read_failures` 注入六种解析或排序失败，核对无删除、旧快照不变、随后可重试 | Shell 命令替身覆盖故障分支，隔离内核另验正常路径 |

[Android 10 至 17 的只读任务](https://github.com/lcx08091-source/hnc-v6/actions/runs/51573365569)十个作业完成。此前 [51571048747](https://github.com/lcx08091-source/hnc-v6/actions/runs/51571048747) 与 [51572380200](https://github.com/lcx08091-source/hnc-v6/actions/runs/51572380200) 各有五个选网查询失败。独立读取复现系统异常后，只在已识别的镜像和对应异常下记录原生正向子项跳过，并验证 HTTP 不可申请写入。API 31–32 为框架异常，33–35 为服务拒绝取表，36、37.0、37.2 返回空表，29–30 仅核对旧首选模式。未取得非空硬件原表。[更新助手后的矩阵](https://github.com/lcx08091-source/hnc-v6/actions/runs/51575594012)在 `ed4ae63a` 上同样完成十个作业，保留相同五项原生查询跳过。版本门槛、消息声明与模拟器任务均不能证明锁频成功。

### 虚拟单卡试切

在专用分支 `codex/kvm-virtual-sim` 上运行。各次均基于 `ed4ae63a` 的正式处理器和 DEX，使用全新 x86_64 AOSP 单卡镜像。临时测试程序、写入入口和虚拟卡准备步骤都没有进入模块或常规只读工作流。

- [首轮 `f72cda26`](https://github.com/lcx08091-source/hnc-v6/actions/runs/51577423554) 在 API 36、37.0、37.2 上暂停 5G，自动恢复后读回原值。API 31 至 35 的五个作业失败，默认虚拟卡没有允许 LTE，HNC 保持只读。
- [补充初始条件 `0df3ac0d`](https://github.com/lcx08091-source/hnc-v6/actions/runs/51578149226) 在这五个镜像上先断言原始状态不提供试用。单独用 AOSP 命令准备允许 LTE 的虚拟卡，再通过 HNC 允许 5G，等到期恢复，最后还原并核对镜像原值。五个作业均通过。
- 八个试切作业都使用产品的 60 秒计时，含请求和核对历时约 60.65 至 61.14 秒。试用中与恢复后比较完整 USER 偏好，并用系统按槽命令复核 LTE 与 NR。没有提前调用恢复接口。
- [进程中断 `1bf9f494`](https://github.com/lcx08091-source/hnc-v6/actions/runs/51578843340) 在 API 31、36、37.2 的一次性模拟器中，目标读回后终止独立试切进程。新进程读取记录，调用模块的 `hnc_httpd -recover-radio` 并核对偏好、记录清理和第二次执行的幂等性。三项均通过。

以上仅验证 Android 用户偏好。双卡角色相反、换卡和通话在替身上覆盖。实际双卡路由、蜂窝驻留、基带锁定和解锁仍须真机验证。

### 跨组件验证

- [Android 16](https://github.com/lcx08091-source/hnc-v6/actions/runs/51584101216/job/159433084447) 和 [Android 17 API 37.2](https://github.com/lcx08091-source/hnc-v6/actions/runs/51584101216/job/159433084789) 通过移动宽度 Chromium 操作压缩后的 WebUI。用测试管道代替管理器，连接虚拟机里的真实 Go 路由、DEX 和电话服务。取消未下发，依次核对暂停 5G、保留、允许 5G、恢复、再次允许和保留。最终 USER 偏好与原值一致，恢复记录已清理。
- [同轮 Linux 作业](https://github.com/lcx08091-source/hnc-v6/actions/runs/51584101216/job/159433085713) 中，隔离内核通过高通六类策略与恢复测试，覆盖错误事务号、仅回执未生效、其他工具的锁与过期 UIM。使用真实 QRTR 套接字，服务端是测试替身。后续八台来宾因运行器失去 KVM 设备访问权限未能启动，所以该轮总体失败。
- 在每次启动前核对当前作业用户的设备授权后，[八组 Linux 6.12.117 KVM 网络测试](https://github.com/lcx08091-source/hnc-v6/actions/runs/51584608996/job/159434793773) 均完成，包含离线清理提交前后中断与恢复、限速、双设备、抖动与随机丢包、IPv6、持续传输、能力变化和语音护航。双设备同期满载，各方向排除预热后约 42 秒。下行配置 8 和 2 Mbps，TCP 有效吞吐分别为 7.652 和 1.913 Mbps，上行配置 12 和 1 Mbps，分别为 11.479 和 0.956 Mbps。HTB 计数比应用载荷高约 4.56%。单向各设 60 ms 延迟和 20 ms 抖动时，150 个样本的 RTT 中位数为 119 ms。单向各设 12.5% 丢包时，下行 170/1200，上行 132/1030，撤销后 40/40 应答。
- 本地单核软件模拟在并发构建期间的完整一轮中有两组失败。离线清理未在 30 秒内到达提交后注入点，完整流程撤销弱网超过 35 秒。早期部分双设备吞吐也低于测试门槛。未放宽断言或延长生产超时。KVM 结果不能排除低端手机高负载时的性能风险。

上述专用作业分别基于 `33629bc1` 和 `df334057`。与候选 `3cb34863` 比较，`daemon`、`src`、`tools/applabel`、`webroot` 和 `bin` 中仅有两个额外的 AVD 测试文件。专用工作流和这些测试入口未打入模块。

### 对应入口

```sh
python3 -B test/fixtures/radio_cards630.py
node test/js/radio_contract.cjs
node test/js/ksu_radio.cjs
(cd daemon/hnc_httpd && go test -race -count=1 -run 'Test(Radio|Control|DDS)' ./internal/qmibands .)
(cd daemon/hnc_httpd && go test -race -tags hnc_trial_lab -count=1 -shuffle=1362037 ./internal/qmibands ./cmd/radiotrial ./cmd/radiocheck)
```

参见[本机验收与恢复](ANDROID-v6.3.0.md)、[API 契约](API.md#按卡试用与恢复)及[只读镜像测试](../tools/radio-kvm/README.md)。以下 RC1 历史结果沿用原统计周期，不作为本次实测。

## RC1 · v6.3.0-rc.1

本轮从 Dev `v6.3.0-alpha.4`（`d14bc02d`）继续。候选版本号 `6029301`，稳定通道保留 v6.2.0。以下记录开发阶段已执行的验证及其边界。安装包和 GitHub Actions 以同一候选标签为准。真机验证与退回稳定版请先看[手机测试和恢复](ANDROID-v6.3.0.md)。

## 和上一版相比

| 使用场景 | 发现的问题与处理 | 可复查的证据 |
|---|---|---|
| 触摸与重连 | 设置页预热后入口移动约 49 px。提前保留位置，断线时释放旧请求，重连后重新读取通知及共享状态。保留五种主题与玻璃布局 | 基线的 `settings_lazy_contract` 超时，其他 15 组通过。`b80e9eca` 修复，`5e56d1ba` 的 Chromium 与 Go 联动 16 组通过。另有 `b8db99b0` 新增的账单联动 |
| 浏览器刷新 | 页面重新校验时，304 响应沿用了 API 策略，浏览器会阻止脚本和样式，卡在启动页。改为在压缩前按完整 HTML 生成加载策略，首次访问和缓存校验保持一致。静态页面单独声明字体来源，恢复液态玻璃与赛博主题的内嵌数字字体 | `TestWebUIHTMLRevalidationKeepsScriptPolicy` 覆盖三页、两种编码和服务重启。Chromium 通过真实回环 HTTP 配对、保存通知、重启进程并刷新，修复前 28 个资源被阻止，修复后设置可回读。使用临时数据，未发送通知 |
| 蜂窝测量 | 评估只读缓存。新增本机单次刷新与搜索，拒绝过期记录，取消、切卡或断线后丢弃旧回调 | `acae61ba`、`23fbf854`、`669462a7`。JVM 的 71 个测量用例和 76 个制式用例使用框架替身。另测 Android SDK 34 编译和 DEX 缺类拦截 |
| 4G / 5G 与频段 | 双卡偏好、驻留状态和运营商限制分开显示。核对两槽、短时旧读数、落盘失败、超时及重启恢复 | `c5415ab1` 至 `d3dcf0a7` 的恢复测试使用替身。`5072e84a` 后在真实 Linux QRTR 上对模拟服务做 32 次请求，前后均为 8 个文件描述符，静默服务约 3.05 秒退出 |
| 设备限速、弱网与 SQM | 撤销时遇到 IPv6 同步占用或队列重建，可能超时或误用旧回执。按当前接口、入口过滤器、队列和实际参数复核归属，给 SQM 恢复预留时间 | 隔离内核曾复现 `delay_clear` 超时和 `delay_set` 冲突。`a2fb33b7` 到 `143f0f1b` 修复。`0ae89bd9` 更新两份命令轨迹，逐条比对确认写命令保持一致 |
| DPI 与设备列表 | 连接表截断、过期、切换热点时清除失效计数。限制域名映射续期到原设备与有效期。历史批次按采样日重试 | `509de07b` 至 `08f9ef29`、`36d71377`。更新依赖过期时间戳的旧样例，同时保留过期反例。真实 Linux 连接表和设备发现另在隔离内核运行 |
| 本机用量与配额 | 运营商校准只累加录入后的增量。截断和跨卡数据不参与对账。用实际字节判断提醒，当天账单、接口计数与已发提醒一同恢复 | `587bba2c`、`39dc4ecc`、`24e2788a`、`3ad87094`，以及下方异常注入。账单不可用时返回 503，保留原文件，暂停依赖该数据的校准和告警 |
| USB、热点性能和待机 | 手动选择 USB 用途后释放自动请求。温控暂停、接口消失或被重建时检查原队列和外部修改。限制重复故障重试，空闲事件不提前唤醒采样 | `154ac07a` 到 `974b169f`、`c62f6631`。USB 使用 JVM 回调替身，Linux 队列恢复在隔离来宾中验证。Android 功耗和厂商授权待测 |
| 升级与退回 | 6.2.0 无法直接接受部分新版配置。为已经暂停的设备提供本地 `prepare-620`，保留可恢复的快照 | `f40e0fe6`、`976d7236`。临时目录模拟稳定版和 alpha.4 升级、多次升级、降级、回滚和卸载，另用 BusyBox ash 和 mksh 检查降级流程 |

## 已实测的网络行为

使用无外部网卡和宿主磁盘的 QEMU 来宾，Linux 6.12.117，来宾内通过虚拟网卡传输实际数据。移动端输入与 Go 处理函数通过单独的 Chromium 联动测试核对。Android 驱动、硬件卸载与基带均未参与这些测量。

- `5e56d1ba` 的单客户端测试先核对 1 和 1.5 MB/s 对应 1,000,000 和 1,500,000 字节每秒。随后切换为下行 2、上行 1 Mbps，预热后分别接收 10,000,000 和 5,000,000 字节，耗时 41.82 和 41.81 秒，应用层约 1.913 和 0.957 Mbps。清除后复测解除上限。
- 同一提交的往返额外延迟目标 120 ms，每方向 60 ms 并加 20 ms 抖动，实测 P10、P50、P90 约为 93.9、124.0、163 ms。每方向丢包率 12.5%，两段分别丢 138/1200 和 125/1062，往返共丢 263/1200。清除后收到 40/40 个回包。
- `2cab62cc` 增加两台 IPv4 客户端同时满载、单独丢包和逐台撤销。开发中两次的 A 下行分别为 7.575 和 7.208 Mbps，目标 8 Mbps。第二次内核计数字节比有效载荷多约 4.56%，尚不能解释全部差距。只给 B 施加 100% 丢包时，A 收到 9/9，B 收到 0/9，清除后 B 恢复 9/9。没有以这些结果推断其他内核的吞吐量。
- `test_app_state620.sh` 在宿主并行编译时曾达到 6 秒超时，alpha.4 同样可复现。隔离 CPU 后，基线、带构建产物的版本及 `793a170d` 分别通过全部 58 项。保留原超时和断言。

## 账单异常注入

- 已记录 512 MiB 的接口遇到残缺读数，原先下一次可能把 8 MiB 增量记成 520 MiB。`bd591c0a` 保留上一次完整计数，同时保留独立的 SIM 判断。
- 同一秒连续保存且运行目录无法写入时，`083b1e79` 按提交顺序恢复较新的用量及提醒记录。日账重试成功、恢复副本清除失败后又重启，旧副本曾把 136 MiB 还原成 108 MiB。`793a170d` 优先使用更新的日账。
- 测试通过临时目录与可控时间模拟重启、存储失败、跨日和丢失运行目录。无法保证在所有卷均不可写、掉电前数据未保存时找回用量。接口归属和运营商账期仍须在真机对照。

## 蜂窝功能边界

- `requestCellInfoUpdate` 刷新小区，`requestNetworkScan` 单次搜索 LTE 和 NR。搜索由用户确认，Android 的搜索时限参数最小值为 60 秒，助手约 15 秒后请求停止。仅在收到完成回调后展示有效结果。搜索可能包含其他网络，记录数不能当作基站数。通话、切卡、关闭定位、取消会中止采样。
- 保留有效 PCI 0。多频段不猜测单个频段。制式核对使用 Android 公开接口。高通可按需尝试读取 DMS Get Band Capabilities 与 NAS Get System Selection Preference，结果不绑定卡槽。天玑保留 Android 路径。
- 现有手机证据只支持按槽读取偏好以及人工看到 Shell 测试通知。两个固件允许列表均为空。请通过系统设置切换 4G / 5G。**HNC 内切网、锁频段、锁频点、锁 PCI 和对应解锁均未向设备开放。** 需在具体固件上证明卡槽归属、写入、回读、失联及重启恢复，才能逐项启用。

## 复验入口

在干净的同一提交上按项目依赖准备 Go、Node、Playwright、Chromium、JDK 和 Python。输出目录使用新的空目录。

```sh
sh bin/version_consistency_check.sh
sh bin/pitfall_lint.sh
python3 -B -m unittest discover -s tools -p 'test_*.py' -v
(cd daemon/hnc_httpd && go vet ./... && go test -race -count=1 -mod=readonly -timeout 35m -shuffle=6300120 ./...)
(cd src/dpid && go vet ./... && go test -race -count=1 -mod=readonly -timeout 35m -shuffle=6300120 ./...)
python3 -B test/js/run_contracts.py --ref HEAD --out /tmp/hnc-accept
sh test/run_all.sh
```

构建和归档检查见 [GitHub Actions 工作流](../.github/workflows/build.yml)。裸源码可能跳过依赖预编译文件的安装测试，打包后需另外检查。内核测试脚本只可在隔离的测试来宾内运行，勿在日常使用的手机或宿主上直接执行。
