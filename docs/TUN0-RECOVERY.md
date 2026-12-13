# 热点与 VPN 共存的升级和回收

适用于 HNC 6.2 候选版的 IPv4 策略路由和 mangle 规则。VPN 启用后，手动执行全量恢复或还原备份可以触发核验。后台只会重试清理已登记的规则，不会启动 VPN 或主动添加绕行策略。

## 6.1.x 的兼容问题

在无外接网卡的 Linux 6.12.117 虚拟机中，用 iproute2 6.15.0 和 iptables 1.8.11 legacy 实测，旧版 HNC_TUN_GUARD 同时包含 TCPMSS 与网关规则。接入 FORWARD 成功，接入 PREROUTING 时内核返回 Invalid argument，退出码 1。两个入口共用链时，TCPMSS 出现在不允许的钩子上。

| 入口 | 6.2 目标链 | 预期内容 |
| --- | --- | --- |
| FORWARD | HNC_TUN_GUARD | 热点与 VPN 接口之间双向 TCP SYN 的 MSS 随路径 MTU 调整 |
| PREROUTING | HNC_TUN_LOCAL | 从指定热点口到该口网关 IPv4 单地址的 ACCEPT |

旧版只挂好 FORWARD 时，须精确匹配当前拓扑、旧链全部内容、入口和每个热点口的 HNC HTB 根归属，才能迁移。旧策略路由若已提供整段前置直连，可以直接复用。HNC 不接管、不删除这些路由。新增规则只从 8960 至 8975 的空位中选取。

## 诊断与恢复

查询 /api/v6/multi_iface 时，已确认没有目标的 shape_targets 与 managed_downstreams 返回空数组，接口列表不可用时返回 null。primary_downstream 只展示本轮确认的整形接口，过去的 ACTIVE 记录不能证明该接口仍处于热点模式。

- 当前启动的归属记录是 run/tun0_owned.json。丢失、损坏、优先级冲突、同名链被其他组件改写时，无法确认归属的对象会保留并告警。请保留运行目录，不要按优先级批量删规则或清空 mangle 表。
- 运行中清理规则由 HTTPD 接手。停机时通过已安装的 daemon/hnc_httpd/hnc_httpd 的 -cleanup-tun0 维护入口执行。存在活跃 HTTPD 时该入口退出 75，不能绕过单实例锁。
- run/tun0_cleanup.pending 表示清理需要复核。解除故障后可以重试原清理操作。运行中的策略循环也会低频复核，失败后的最短等待逐步增加到 5 分钟，实际执行时间依赖策略循环唤醒。手动全量恢复会先处理待清理状态。
- 若必须回滚，先用当前版本完成清理并保存配置备份。旧版没有新的归属校验和分链逻辑。证据缺失时请保留现场，由有权限的维护者确认来源，避免覆盖其他 VPN、系统或模块的策略。

## Android Root 真机验收仍待执行

在可中断网络的测试机上，先备份 HNC 配置。记录机型、系统版本、内核、Root 管理器和 VPN 软件版本。使用测试热点和自有客户端，分步骤在 Root 终端采集状态。

~~~sh
cd /data/local/hnc || exit 1
ip -4 rule show
iptables -t mangle -S
ls -l run/tun0_owned.json run/tun0_cleanup.pending
tail -n 80 logs/service.log
~~~

1. 先记录未打开测试 VPN 和热点时的基线。打开两者，执行手动全量恢复两次。两次应只有各一个预期入口，外部同优先级策略保持原样，重复操作无新增副本。若命令查表失败，界面应提示风险。
2. 验证手机 VPN 连接、热点客户端访问网关、客户端联网及较大 HTTPS 传输。记录开启前后的失败情况。规则读回不能证明具体设备的路径 MTU 和吞吐量。
3. 分别关闭 VPN、关闭热点，等待状态稳定后复查。已登记且可确认为 HNC 所有的对象应被回收。再从 WebUI 清理规则，确认原有配置仍保留，清理成功时不应残留两份运行记录。正常情况下 ls 会报告文件不存在。
4. 观察失败时先保存以上输出，再解除故障并重试。恢复原热点、VPN 和 HNC 配置。对外提供日志前隐藏个人地址、设备标识和应用信息。

## 可复现检查

~~~sh
(cd daemon/hnc_httpd && go test -race -count=1 -shuffle=620411 -run '^Test(Tun0|Cleanup|Wave4BackupGuards|V6MultiIface)')
sh test/run_all.sh unit/test_tun0_cleanup
sh test/run_all.sh unit/test_cleanup_readback
sh test/run_all.sh unit/test_iptables_lifecycle
~~~

上述命令使用替身和临时文件。真实内核回归入口是 daemon/hnc_httpd/dataplane_limit_guest_test.go 的 TestLimitIsolatedKernel，限专用虚拟机运行，需 hnc_kernel_vm 构建标签。使用独立 veth 和虚拟隧道核验规则，不能代替 Android VPN 服务、厂商内核和真实蜂窝网络验收。\n\n在同一源码的 daemon/hnc_httpd 下，用 CGO_ENABLED=0 go test -c -tags hnc_kernel_vm 构建测试程序，并用 CGO_ENABLED=0 go build 构建维护程序。仅在网络完全隔离的专用来宾内加载 xt_TCPMSS，配置测试所需的 wlan2 与 ifb0 后，将 HNC_LIMIT_VM_MODE 设为 ifb，HNC_TUN0_CLI 指向来宾内的维护程序，HNC_TUN0_SCRIPTS 指向当前版 bin 脚本目录。运行 TestLimitIsolatedKernel 时会额外验证维护锁、手动清理交接和隧道退出。
