# HNC v6.3.0 开发与验收记录

候选阶段基线为 Dev `v6.3.0-alpha.4`，提交 `d14bc02d`。继承五种主题、玻璃布局和按需加载。稳定通道继续指向 v6.2.0。硬件验收见[手机测试和恢复](ANDROID-v6.3.0.md)。本页的云端结果不证明真机效果。

## 分阶段核对

| 目标 | 基线与缺口 | 复现或验证 | 状态 |
|---|---|---|---|
| 触摸入口与按需加载 | 设置页加载完成后控件移动，旧触点可能落到上一行 | 基线在 Chromium 与 Go 的 16 组联动中 15 组通过，`settings_lazy_contract` 超时 | 定向复查中 |
| 刷新邻区、搜索周围网络 | 原有评估只取缓存。新增本机单次请求，区分服务、邻区和搜索记录 | JVM 模拟、Go 竞态与 Chromium 联动，见下文 | 云端定向通过，真机待测 |
| 4G / 5G 偏好与恢复 | 两个固件表都为空。核对两槽原值、超时和进程重启 | `TestRadioTrial`、`TestRadioVerify`、`TestRadioDual` | 复核中 |
| 频段、频点与 PCI | 设备能力、按卡策略、实际驻留及恢复须分别确认 | 骁龙和天玑需要独立的硬件证据 | 未授权写入 |

## 主动采样

- 评估继续读取系统缓存。刷新使用 Android `requestCellInfoUpdate`。单次搜索使用 `requestNetworkScan`，只选 LTE 与 NR，不指定运营商、频段或频点。系统搜索上限的最小值为 60 秒，助手约 15 秒后请求停止。只有收到完成回调才展示截止前的部分结果。通话、切卡、关闭定位和取消会中止采样。系统受限时仍可用缓存评估。
- 只传递逻辑卡槽、测量时间和固定无线参数。丢弃早于本次请求、时间异常以及角色矛盾的记录。保留有效 PCI 0，多频段不猜单个频段。搜索可能包含其他网络，不能用于确认驻留、吞吐或锁定。
- `python3 -B test/fixtures/radio_survey630.py` 用本地 JVM 替身复现了首轮的 6 个失败场景。完成回调会覆盖先前的无效数据，超过上限时遗漏计数偏大。修复后 52 个场景通过。另用 SDK 34 的 android.jar 和 D8 编译，保留原 USB 助手回归和缺失 DEX 类的打包拦截。
- `daemon/hnc_httpd` 下运行 `go test -race -count=1 -run '^(Test(FeatureLocalOnly630|RadioSurvey|RadioAPI630)|FuzzRadioSurvey)' .`。使用合成测量和真实子进程管道验证超时、后台中止与迟到结果隔离。最初测试对响应头仅预期 no-store，随后按现有 HTTP 契约精确核对包含 no-cache、must-revalidate 和 max-age=0 的完整值。
- `node test/js/radio_contract.cjs` 用 Chromium 触控真实页面并经标准输入调用 Go 处理函数，电话服务用替身。另在仓库根用 `python3 -B test/js/run_contracts.py --ref HEAD --out /tmp/hnc-accept` 可运行同一提交的整套联动检查，输出目录需为空。
