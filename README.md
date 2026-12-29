# HNC · Android 热点管理

[English](docs/README.en.md) · [下载稳定版](https://github.com/lcx08091-source/hnc-v6/releases/latest) · [更新日志](https://github.com/lcx08091-source/hnc-v6/blob/v6.2.1/CHANGELOG.md) · [反馈问题](https://github.com/lcx08091-source/hnc-v6/issues)

在已 Root 的 Android 手机上查看热点设备、统计流量，按设备或应用限速。还可设置访问规则、模拟延迟和丢包，或管理本机应用联网。

## 安装

1. 从 [Releases](https://github.com/lcx08091-source/hnc-v6/releases) 下载模块 ZIP。多数设备选 `arm64`，32 位 ARM 系统选 `armv7`（仅 Magisk）。
2. 用 KernelSU、SukiSU、APatch 或 Magisk 安装并重启。
3. 打开模块 WebUI，或在手机浏览器访问 [127.0.0.1:8444](http://127.0.0.1:8444/) 并按提示配对。

## 更新与暂停

[6.2.1 真机检查与回退](docs/ANDROID-v6.2.1.md) · [通知、设备状态和运行路径](ARCHITECTURE.md#621-运行路径)

从铃铛或「告警与配额提醒」打开系统通知。本机可设置类别、免打扰和试发，远程页面只读。系统未确认时先查看通知栏和最近结果。

- **设置 → 关于 → 模块更新**。默认检查稳定版。Dev 包含预发布版，可能不稳定。支持本机桥接的 ARM64 管理器可单独切换订阅。
- **设置 → 维护 → 暂停 HNC**。请先关闭热点。暂停会撤销网络管控，配置保留。重新打开模块 WebUI 即可恢复，无需重启。

功能取决于 ROM 和内核。应用识别是流量特征推断，无法还原加密页面内容。请仅管理获授权的网络。

[兼容性](COMPATIBILITY.md) · [架构](ARCHITECTURE.md) · [许可](LICENSE)
