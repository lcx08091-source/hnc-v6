# HNC v6.5 的 RC4 起点

2026-12-29（UTC）从 [hnc-v6 的 dev 提交](https://github.com/lcx08091-source/hnc-v6/commit/8d5680fd0911a0de73a15799e028d78fa4413546) 克隆。此前工作目录为空，未移动任何已有分支。

| 项目 | 记录 |
|---|---|
| 模块 | `v6.3.0-rc.4`，`versionCode=6029304` |
| 上游 RC4 | `e8da98da81881d9f521011fe1c4572ae5aeb8773` |
| dev 与本地附注标签 `v6.0-rc4-baseline` | `8d5680fd0911a0de73a15799e028d78fa4413546` |
| 工作分支 | `feat/v6.5-release`，起点与标签一致 |
| 稳定通道 | `v6.2.0`，`6020000`。冻结时未触碰远端 main 或 OTA |

`v6.0-rc4-baseline` 是本次约定的回滚名称。上游版本号为 6.3，dev 比 RC4 多一笔手机指南和截图提交。用 `git diff --exit-code v6.3.0-rc.4 dev -- . ':(exclude)docs'` 确认文档以外无差异。可用 `git worktree add --detach ../hnc-rc4 v6.0-rc4-baseline` 另开回滚工作区，保留当前改动。发布工作流监听所有 v 开头的标签，基线标签仅保存在本地和 Git 归档。

## 环境与隔离

- Debian 13 x86_64，Linux 6.12.122，8 个逻辑核。Go 1.27.5、Node 22.22.0、NDK r30、SDK 34、Build Tools 34.0.0、主机 Clang 19、libbpf v1.4.7（`ca72d073`）。基线 dex 使用 JDK 21，javac 对 source/target 8 有三条过时提示，正式构建按工作流使用 JDK 17。
- 本机 Codex CLI 0.180.0。保留 [并发键](https://learn.chatgpt.com/docs/config-file/config-reference) `agents.max_concurrent_threads_per_session = 48`，用 `codex features enable multi_agent_v2` 开启本机列为 stable 的实现，已备份配置。用 `codex app-server --strict-config --print-startup-config` 校验。主线程不占这 48 个名额。只读任务分批，写任务最多 8 个，按工作树和文件分配所有权。
- 测试在独立网络、进程与挂载命名空间中运行。真实网络预检额外使用非特权用户命名空间和 Bubblewrap。先比对命名空间标识、确认只有 lo、没有默认路由，再建立客户端、热点与上游的私有 veth 链路。只给实验网段添加路由，退出销毁整个进程树。
- 真实链路运行从同一源码编译的 Linux 版 hnc_httpd、hnc_dpid、hnc_watchdog、hotspotd。由看门狗发现实际邻居，由 ./bin/capability_probe.sh 探测内核。验证了浏览器一次性配对、双向队列回读、iperf3 接收、双栈 ping 和本地 HTTPS 采集。Linux 的硬件卸载适配器为 null。Android 无线固件、Root 管理器与蜂窝服务仍需要手机验收。

## 冻结点验证

在干净的 git archive 副本执行构建工作流中的本地步骤，跳过远程发布。先做源码检查，打包前注入文档版本，压缩 WebUI，验证两个 ABI、16 KiB 对齐、组件和内嵌版本。

| 验证 | 基线结果 |
|---|---|
| Shell 语法、独立和内联 JS、版本一致性、静态预检 | 通过。源码预检有 4 项提示，成品自检均为 0 失败、0 警告 |
| Go | 两个模块均通过 go build、go vet。src/dpid 中 27 个有测试的包全过。daemon/hnc_httpd 的全量测试发现下列 6 项失败 |
| ./test/run_all.sh | 172 个文件，2485 项通过，3 项按条件跳过。在双架构构建副本补跑 2 项制品测试均通过，另在隔离用户及网络空间运行设备发现可选场景，全部步骤通过 |
| Python 工具 | 23 项通过 |
| 独立前端脚本 | 42 个通过，包括 Chromium 交互、语法与页面状态检查 |
| Chromium 和 Go 契约 | 17 组通过。浏览器跑在独立 netns，契约夹具仅用于功能检查 |
| Android | ARMv7 的 vet 和测试二进制交叉编译通过，arm64、armv7 两个 ZIP 与 DPI 规则包均已构建 |

可选的 ./test/sim/run_devscan_sim.sh 首次因沙盒无法挂载独立 sysfs 失败，补全沙盒内挂载后原脚本通过。该用例使用真实 Linux 邻居和模拟 DHCP 名称。原有单元测试中的夹具只用于验证分支和契约。RC4 的链路预检只确认测量路径可用，v6.5 的正式实测另见同目录下的 sla_result.json。

## 未改动源码时的失败记录

在 daemon/hnc_httpd 执行 `go test -count=1 ./...`，下列 6 个顶层测试失败。它们随冻结点保留，修复只能进入开发分支。

| 原测试 | 首次运行观察 |
|---|---|
| TestDeviceDirectory620DPIEvidence | 已过期或来自未来的 DPI 快照仍被当作在线证据 |
| TestPolicyHistory620RealZero | 本期已有零增长观测，接口仍给出空记录 |
| TestReadonlyStatus620Live | 数据源状态与实际规则内容不一致 |
| TestRMAC620ReconnectRechecksEvidence | 有效新数据未恢复既定继承 |
| TestSelfcheckDPISession620 | 换代后自检与 DPI API 结论不同 |
| TestUsageSessionChangedOwnerCounterGap620 | 设备换主时误将旧连接字节记入新设备 |

对 6 项单独复跑，tmpfs 和工作盘都出现失败。对相同路径交替写 150 次等长不同内容，在 tmpfs 有 150 次、工作盘有 136 次观察到 inode、大小、mtime 和 ctime 完全相同。把同一份文件元数据当作同一份内容有风险。验收保留全部原断言，补充不依赖调度速度的回归。
