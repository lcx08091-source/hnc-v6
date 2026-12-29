# HNC · Android 热点管理

[English](docs/README.en.md) · [下载稳定版](https://github.com/lcx08091-source/hnc-v6/releases/latest) · [更新日志](CHANGELOG.md) · [反馈问题](https://github.com/lcx08091-source/hnc-v6/issues)

在已 Root 的 Android 手机上查看热点设备、统计流量，按设备或应用限速。还可设置访问规则、模拟延迟和丢包，或管理本机应用联网。

**v6.5.0-rc.1 · Dev 候选版**　在设备列表展开设备，进入「网络控制」核对上、下行限速。保持传输几秒后再次核验，可查看队列计数增量。分析页新增当前热点的 QUIC 握手计数。升级前请先导出配置，保留原来的安装包。见[真机测试与退回 RC4](docs/v6.5/05-rc1-phone.md)和[预发布前的 Linux 验收](docs/v6.5/04-v6.5-release-gate-report.md)。

**蜂窝网络**　在手机本机的「设置 → 蜂窝网络」查看两张卡的 5G 许可。可点选保留的频段。支持的高通机型还可从当前小区试用 5G 单频点或 4G、5G 频点加 PCI。手选频段无需定位，读取小区需定位。撤销后仅有回执时会保留提醒，不能据此确认解锁。操作可能断网，先看[真机验收及恢复](docs/ANDROID-v6.3.0.md)和[兼容性](COMPATIBILITY.md)。

## 安装

1. 从 [Releases](https://github.com/lcx08091-source/hnc-v6/releases) 下载模块 ZIP。多数设备选 `arm64`，32 位 ARM 系统选 `armv7`（仅 Magisk）。
2. 用 KernelSU、SukiSU、APatch 或 Magisk 安装并重启。
3. 打开模块 WebUI，或在手机浏览器访问 [127.0.0.1:8444](http://127.0.0.1:8444/) 并按提示配对。

## 更新与暂停

- **设置 → 关于 → 模块更新**。默认检查稳定版。Dev 包含预发布版，可能不稳定。支持本机桥接的 ARM64 管理器可单独切换订阅。
- **设置 → 维护 → 暂停 HNC**。请先关闭热点。暂停会撤销网络管控，配置保留。重新打开模块 WebUI 即可恢复，无需重启。

功能取决于 ROM 和内核。应用识别是流量特征推断，无法还原加密页面内容。请仅管理获授权的网络。

[兼容性](COMPATIBILITY.md) · [架构](ARCHITECTURE.md) · [许可](LICENSE)
