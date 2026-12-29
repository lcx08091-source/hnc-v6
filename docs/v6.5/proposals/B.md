# 队列与设备

每对编号来自同一个只读子任务。奇数为近期改进，偶数为探索构想。以下是 RC4 提案，是否实施以 [评审结论](../01-approved-spec.md) 为准。

| 编号 | 方案 | RC4 代码入口 | 预期收益与做法 | 代价与验收 |
|---|---|---|---|---|
| B01 | 统一全局突发档位 | ./bin/tc_manager.sh 的 gs_write 按模式选桶，daemon/hnc_httpd/dataplane_netlink.go 的原生全局路径需核对。 | 全局双向和批量路径按保存的档位选桶，避免路径切换改变短时速率。 | 需保留总量语义并检测模式变化。核对 10 Mbit/s 各档字节数和内核回读。 |
| B02 | 设备弹性带宽池 | daemon/hnc_httpd/dataplane_limit_apply.go 的 applyLimitClass 将保底与上限设为相同值。 | 按权重配置保障带宽，允许共享空闲份额并保留硬上限。 | 增加配置、回放与回滚分支。验证两台设备争用及一台退出。 |
| B03 | 缩短低速占位队列 | ./bin/tc_manager.sh 的 netem_limit_pkts 对占位叶设下限，原生 pfifo 下限不同。 | 仅按实测结果调整低速空闲模拟队列，保留用户弱网参数。 | 过短会丢包。验收双向低速吞吐、小包 P95 与丢包率。 |
| B04 | 队列盲选试用 | daemon/hnc_httpd/action_dev_sqm.go 的 setSQM 保存开关，脚本按能力选队列。 | 两局应用体验匿名切换可用队列，评分后揭示结果。 | 增加试用状态。退出恢复原策略，冲突时停试。 |
| B05 | 减少相同限速重写 | daemon/hnc_httpd/dataplane_netlink.go 的 nlUpsertDeviceHTBWithDir 已能复用一部分分类器。 | 校验实际类参数和双栈分类器签名，仅补差异。 | 核对内核取整和归属。重复提交无多余写入，差异仍被修复。 |
| B06 | 双后端对照诊断 | daemon/hnc_httpd/dataplane_verify.go 的 runDataplaneVerify 侧重下行。 | 按需比较原生 Netlink 与 tc 的双向队列与速率，显示回退原因。 | 额外查询须限时。接口换代或只读到一侧时标记未知。 |
| B07 | 区分在线状态与地址有效期 | src/dpid/devscan/devscan.go 的 RenderFlat 依赖当前设备和已知地址。 | 跟踪邻居撤回，重发设备表与地址表，保留已知设备身份。 | 需区分邻居缓存回收和租约结束。删除、全量补扫及地址恢复都要验证。 |
| B08 | 回看地址交接 | webroot/js/core.js 的 applyDevices 在换址后清理旧连接。 | 比较同一热点连续完整快照，解释连接页关闭原因。 | 仅在内存保留最近十次，归属不明不连线，换热点清空。 |
| B09 | 在宽限到期时复核地址 | daemon/hnc_httpd/neigh_v6.go 的 Handle 和 ./bin/v6_sync.sh 的 v6_merge 依赖后续同步回收。 | 合并宽限到期任务，复读邻居后更新上下行。 | 需管理额外唤醒。只撤旧地址，回归地址和 IPv4 队列不受影响，待机停表。 |
| B10 | 双栈队列对照图 | webroot/js/devices.js 的 fgNowHtml 未逐个展示地址与上下行队列。 | 展开设备后按地址、方向查看邻居与内核回读时间。 | 增加按需查询。单向未确认独立显示，读取失败和换代不报成功。 |
