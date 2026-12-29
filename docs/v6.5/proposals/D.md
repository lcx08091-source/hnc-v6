# 稳定性与维护

每对编号来自同一个只读子任务。奇数为近期改进，偶数为探索构想。以下是 RC4 提案，是否实施以 [评审结论](../01-approved-spec.md) 为准。

| 编号 | 方案 | RC4 代码入口 | 预期收益与做法 | 代价与验收 |
|---|---|---|---|---|
| D01 | 等长改写后读到新内容 | daemon/hnc_httpd/jsoncache.go 的 readSnapshotVersion 用文件属性命中。limit_policy.go 的 addObserved 还需区分采样。 | 限长读取并核对内容，按解码精度复用对象。明确真实零观测的采样时间。 | 多读文件。固定 mtime 原地改写后立即读新值，原六项断言通过，同一采样不重复计量。 |
| D02 | 整组发布账期配置 | daemon/hnc_httpd/limit_policy.go 的 readBillingSnapshot 分读套餐和规则。 | 在锁内发布整组代次，冲突时重读或暂缓结算。 | 所有写入口需同步改造。逐项更新时只见完整旧组或完整新组。 |
| D03 | 中断后只补未完成的步骤 | ./bin/watchdog.sh 的 wd_full 在 wd_finish 前仍保留核心任务。 | 核心队列核验成功后，记录剩余步骤和接口代次，重启时先核实再补。 | 增加写盘和恢复分支。改变接口不重放旧任务，已确认的队列不重复拆建。 |
| D04 | 自愈过程回放 | src/dpid/cmd/hnc_watchdog/actionstats.go 的 actionFailed 统计返回码。 | 在自检中展示触发、退避、降级和复核次序。 | 维护定长事件缓存。无额外脚本，缺少复核显示待确认。 |
| D05 | 明确管理写入冷却时间 | daemon/hnc_httpd/writelimit.go 的 CheckAndIncr 按身份计数但只返回布尔值。 | 429 带准确剩余秒数，WebUI 给出恢复提示。保留写入、读取与推送的正常鉴权契约。 | 需要可控测试时钟。验收第 61 次的等待时间和到期恢复，不自动重放写请求。 |
| D06 | 自动生成接口变化清单 | daemon/hnc_httpd/server.go 的 handler 分组注册，docs/API.md 手工维护。 | 用 Go 语法树比对路由、动作和调用点。 | 动态路径要补注。增删样例结果稳定、可重现。 |
| D07 | 合并本机采集配置变更 | src/dpid/cmd/dpid/inotify_watch.go 的 selfSignal 按文件名入队，队列有限。 | 按变更类型合并唤醒，消费时以最新授权和磁盘状态为准，优先处理停止采集。 | 处理消费中再写入。连续切换后状态一致，不重复扫网卡。 |
| D08 | 区分保存和重载回执 | webroot/js/stats.js 的 rulesAct 依据导入脚本返回提示已重载。 | 分别展示落盘、通知和进程接收，允许只重发通知。 | 完整方案需请求编号和跨进程回执。停服与连续保存时结论准确。 |
| D09 | 设备备注原样往返 | webroot/js/devices.js 的 renameSheet 转义名称，core.js 的 curlCmd 引用参数。 | 先组结构化参数，保留必要桥接边界的引用，提示使用纯文本。 | 补页面和桥接契约测试。含单引号和连接符的中文备注只提交一次且回读一致。 |
| D10 | 生成自适应带宽字段契约 | webroot/js/settings.js 的 bandwidthParams 与 daemon/hnc_httpd/autorate.go 分别维护范围。 | 用一份字段表生成类型、单位和校验。 | 增加生成器与迁移。小数重启后完整回读，越界两端一致。 |
