# HNC v6.2.0-rc.1 验收记录

**Dev 预发布，待 Android Root 真机验收。** 发布提交为 [45e4613181c15aa838dc2e71ff3b1177098ac57d](https://github.com/lcx08091-source/hnc-v6/commit/45e4613181c15aa838dc2e71ff3b1177098ac57d)，版本码 `6019301`。本文和专用测试入口在开发分支追加。安装包的内容固定在发布提交。

[预发布包](https://github.com/lcx08091-source/hnc-v6/releases/tag/v6.2.0-rc.1) · [GitHub Actions 49125117986](https://github.com/lcx08091-source/hnc-v6/actions/runs/49125117986) · [改动与问题复现](WORK-v6.2.0.md) · [变更与回退](../CHANGELOG.md) · [真机验收和恢复](ANDROID-v6.2.0.md)

## 渠道和附件

2026-12-13 15:17:48 UTC 发布。先核对发布标签和构建提交，再下载 Actions 的两份归档与全部六个附件。逐字节核对一致后，于 15:18 UTC 快进 `dev`。GitHub API 和实际订阅地址均读回目标内容，公开下载六次均为 HTTP 200。核对时 `main`、默认订阅和 GitHub Latest 均保持 v6.1.1。切换当天 Dev 订阅指向 RC1。ARMv7 仍需选择匹配的包手动安装。

| GitHub 发布文件 | 字节 | SHA-256 |
| --- | ---: | --- |
| `HNC-v6_2_0-rc_1-arm64.zip` | 14,079,458 | `2b6787dd70e3f96e26841ffecf335ebfefee07b4a9ef031552684b0315ca8e89` |
| `HNC-v6_2_0-rc_1-armv7.zip` | 14,865,635 | `e76b59c990eeac725c975a3368b91664f6a2e841c93281d75951408c85dd3d70` |
| `dpi-rules.zip` | 46,986 | `9b71bf9f6bded1a7feb9f6966711d089956e7e8cda6f932183694a5afe283709` |

校验时把以上三个文件和各自同名的 `.sha256` 放在空目录中，执行 `sha256sum -c ./*.sha256`。将校验值与表中对应行对照。模块 ZIP 各含 185 项。核验了 ABI、文件权限、可加载段 16 KiB 对齐、版本字段、两包页面一致性和预览代码隔离。单独的 DPI 包含 483 条规则，与规则源逐条一致。没有扩大流量采集范围。

## 云端验证矩阵

宿主为 Debian 13 x86-64、Linux 6.18.64。使用 Go 1.27.5、NDK r30、JDK 21、Python 3.12、Node 24、Playwright 1.57、Chromium 156。专用来宾为 QEMU 10、Linux 6.12.117、iproute2 6.15、iptables 1.8.11。网络规则实验在无外接网卡、无宿主磁盘的来宾内执行。日志名相对随交付提供的证据目录。

| 场景 | 结果与边界 | 主要证据 |
| --- | --- | --- |
| 两个 Go 模块 | `45e4613` 普通和竞态各通过 HTTP 1,502 项、DPI 与守护 747 项。每轮同一个设备发现测试需要来宾，单独执行通过。两个模块 vet 通过。无测试文件的包不计入用例 | `round28.parsed`、`devsim.final` |
| Shell 与打包 | `45e4613` 源码目录 1,911 通过、3 跳过。两个依赖二进制的选择器用例用产物补测通过。GitHub 构建 1,913 通过、1 个模拟设备用例跳过。纯源码预检有三条缺少待构建文件的提示和一处历史文案提示 | `round28sh.shell`、`artifacts.dev`、`asset-index.ci` |
| 限速、SQM、弱网、撤销 | Linux 实际转发。下行 2、上行 1 Mbit/s 时接收端为 1.952、0.933 Mbit/s。根 HTB 75% 校准时下载 1.300 Mbit/s。注入 101 ms 后九次 UDP RTT 中位数 106.44 ms。100% 丢包时为 0/9，清除后 9/9。双向清零、队列恢复与外部规则保护均核对了内核状态 | `http_lab.final`、`tc_owner.final`、`ipt_guard.final` |
| 热点、接口、硬件卸载 | 设备换址、接口换代、缺项重试、所有权冲突、清理和退出通过。首次 clsact 夹具漏装 `tc_restore_plan.sh`，修正来宾依赖后通过。再次用发布 ZIP 的真实 eBPF 对象及本次源码编译的 Linux 控制器验证，退出后外部过滤器保留 | `vm.final.meta`、`clsact_correct.final2`、`clsact_zip.githubzip` |
| 统计、DPI 与离线清理 | 四个模糊测试目标在竞态检查下回放 258 份历史输入和 14 个种子。检查不可用、空记录、损坏后恢复、在线保护、过期确认及部分失败。未对真实手机的加速转发路径下可见率作结论 | `corpus.final.run`、`joint.ship.*`、`http_lab.final` |
| WebUI 与连接 | 12 组 Chromium 联动通过。统计使用标准输入输出和 HTTP 两种传输各运行 14 组。管理器替身覆盖 34 组和 52 次并发拒绝。用 GitHub ZIP 中的页面重跑 19 个分析页场景及设置页真实 HTTP 断连、503、超时、迟到响应和重试 | `contracts.ship`、`node.ship.ksu_bridge`、`stats-zip.github.packed`、`lazy-package.github` |
| 升级、卸载、回滚 | Linux 临时目录、实际脚本和本地服务，部分 Android 依赖用替身。回退 47 项、卸载 46 项通过。两种超时工具分别通过 14 步升级恢复。原测试改写执行中程序时触发 `ETXTBSY`，增加固定反例并改为同目录换名，保留原断言 | `maint.dev.*`、`rollback.swap.*` |
| 通道兼容 | ARMv7 和 ARM64 Linux 用户态 QEMU 回放线上清单。实际旧版和候选服务器处理器都正确处理默认、稳定、Dev 及稳定通道误入 RC，检查匹配 ABI 的文件名。网络传输由本地回放接管 | `live-channel.1`、`arch-user.live`、`live-download.1` |

`a16c01f` 的服务、脚本、DPI、控制器和模拟网络用例，与发布提交的对应目录 Git 树完全一致。`4e02b6d` 的前后端与发布版一致。后续只改变了回退测试与开发记录。证据中的 `trees.json` 可用于核对这些边界。

### 构建差异复核

初次本地构建使用 Go 1.27.5、NDK Clang 21.0、Android 34 和 D8 8.2。每个 ABI 包内有 180/185 项与 GitHub 完全一致，其余为三份 Go 程序、DEX 和 eBPF。安装时使用上表的发布摘要。

- 采用 GitHub 对应的 Go 1.27.4 复编后，ARM64 三份 Go 程序逐字节一致。ARMv7 全文件比较未通过。另行定位所有差异，三份各有 60、59、58 个不同字节，均位于 `.note.go.buildid` 和 `.note.gnu.build-id`，其他字节和 Go 编译设置一致。
- Android 37.2 和 Build Tools 37.0.0 复编 DEX 后逐字节一致。编译器保留 Java 8 选项和旧接口的弃用提示。
- 使用签名索引校验的 LLVM 21.1.8 复编后，eBPF 指令、映射、重定位和许可节一致。BTF 与调试节仍有差异。实际发布对象在隔离来宾加载通过。该结果不能保证手机厂商内核也支持装载。

后续按 Actions 的构建路径与工具版本独立重建。双架构包各 185 个文件和规则包 1 个文件的内容、权限、压缩数据均与 GitHub 下载件一致。ZIP 文件的成员顺序或时间戳仍有差异，整包 SHA-256 以 GitHub 下载件为准。见 `verify-rc1-exact` 和 `verify-rc1-container`。

## 长测和复现

运行时长按单份日志记录，不跨提交累计。HTTP 用例使用真实回环请求、临时配置、并发读取和 SSE，注入在线时长文件损坏，核对 503、恢复后读数和鉴权拒绝。日志计数字段统计写入测试接收器的字节数，磁盘列仅统计隔离数据目录。RSS 为进程峰值。测试流量和 CPU 数据不能换算成手机功耗。

开发分支的干净克隆在宿主上按预期拒绝启动来宾脚本，返回 77。独占来宾短测用时 143.70 秒，通过。修正 32 位内存统计字段后的来宾短测为 143.69 秒，亦通过。

| HTTP 检查点 | 运行时长 | 请求 | 预期鉴权拒绝 | 503 次数 / 恢复 | 结束时 FD / 协程 | 峰值 RSS（KiB） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `a16c01f` Linux 宿主，发布版相同服务 | 11h40m0.011s | 556,216 | 11,967 | 3,989 / 3,989 | 7 / 2 | 29,844 |
| `4d69ea0` Linux 宿主，早期开发版 | 14h30m2.315s | 688,532 | 14,861 | 4,954 / 4,954 | 7 / 2 | 29,920 |
| `cf5e8db` QEMU ARMv7 用户态 | 1h5m0.115s | 51,529 | 1,109 | 370 / 370 | 7 / 2 | 59,532 |
| `cf5e8db` QEMU ARM64 用户态 | 1h5m0.095s | 51,578 | 1,110 | 370 / 370 | 7 / 2 | 66,496 |

四次 HTTP 长测分别通过。`a16c01f` 另完成 349 组过期凭据拒绝、确认后回读。`4d69ea0` 在后续修复之前，仅供对照。Linux 用户态 QEMU 没有模拟 Android 机型。

看门狗在 `45e4613` 上通过下述夹具运行 6h0m31.821s。记录 184 次探测、1 次日志轮转，确认清理与关闭。参见 `soak-final.summary`、`soak-rc.summary`、`soak-arm.summary`、`soak-arm64.summary`、`soak-idlesix.summary` 及其指向的原始日志。

在干净的发布提交中复现通用检查。按仓库说明准备 Go 依赖、Node 和浏览器。Shell 套件使用临时目录，不在已安装的手机目录操作。

```sh
for dir in daemon/hnc_httpd src/dpid
do
  (cd "$dir" && go test -count=1 ./... && go vet ./... && go test -race -shuffle=620410 -count=1 ./...) || exit 1
done
sh ./bin/ci_preflight.sh
sh ./test/run_all.sh
python3 test/js/run_contracts.py --ref HEAD --out "$(mktemp -d)/contracts"
(cd daemon/hnc_httpd && HNC_SOAK=11h40m go test -tags hnc_soak -run '^TestSoakHTTP$' -v -count=1 -timeout=12h .)
```

看门狗夹具在开发提交 `ec76135` 留存。原六小时实验通过 Go overlay 加入相同测试体，留存版只增加构建标签限制，启动脚本另加空目录检查和用例名核验。测试提供活动快照、探测和动作回执，使用实际状态机、心跳、休眠唤醒、文件回收、日志轮转和停止路径。

1. 在开发分支的 `src/dpid` 目录执行 `CGO_ENABLED=0 go test -c -tags hnc_kernel_vm,hnc_idle_vm -o /临时输出目录/wd.test ./cmd/hnc_watchdog`。选择新的临时输出目录。
2. 仅在无外接网络和宿主盘的独占 QEMU initramfs 中使用。在镜像根目录放入 `wd.test` 和 `idle-mode`，后者内容为 `pilot` 或 `six`。准备 Bash、iproute2、procfs、sysfs 和空的 `/data/local/hnc`。启动参数含 `rdinit=/init hnc_idle_lab=1`。在来宾执行 `test/sim/run_watchdog_idle.sh`，不要在手机或宿主执行。
3. 核对 `TestIdleMaintenance620` 通过、`WATCHDOG_CLOCK_OK`、来宾返回码 0 及真实起止时间。短测覆盖 10 秒、120 秒、活动过期回退、恢复、显式唤醒与取消。六小时模式额外核验日志轮转和有归属的临时目录回收。

## 放行边界

- 真我 Neo7 Turbo 的同机功耗对比、K60 的 KernelSU Next 与系统 WebView、不同厂商热点和卸载、SELinux、真实双向流量、息屏恢复、升级卸载及回退均待 [真机验收](ANDROID-v6.2.0.md)。不能从处理器型号、云端数据或单张截图推断根因。
- 另有 [独立 P2 补丁](https://github.com/lcx08091-source/hnc-v6/commit/b3a0e9164fe1dd3e4211cf51c132987dc35b681a) 处理设备规则删除在硬停后遗留的候选文件。复现中原件和备份均完好。额外校验增加持锁时间，待确认低端设备上的成本和 procfs 兼容性，未纳入 RC1。现有来宾验证的运行目录快照回收与该补丁是两条独立路径。
- 未合入 `main`，未发布 v6.2.0 正式版。
