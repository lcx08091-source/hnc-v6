# HNC Android 加速只读复核

该工作流复核虚拟 SIM 的用户偏好、系统按槽命令与 API 返回，并区分选网范围可读、空表和框架拒读。

## 在 GitHub 上运行

GitHub 托管的 Linux 标准运行器支持 Android 硬件加速，实际以任务内的 KVM 检查为准。工作流名为 HNC Android KVM read-only，在专用分支 `codex/kvm-readonly` 推送且提交说明包含 `[kvm-check]` 时运行。手动入口 workflow_dispatch 另需默认分支上已有工作流。仓库原有的 build.yml 还会响应 main 推送，可能触发构建和发布。本工作流只有 contents 读取权限，没有发布步骤。实际运行可能计入 Actions 用量。

完整矩阵在临时 Ubuntu 24.04 运行器分别测试 Android 10 至 17，镜像为 API 29、30、31、32（12L）、33、34、35、36、37.0 和 37.2。可在 [kvm-check] 后加 [legacy-only] 单测 29、30，或加 [android-10] 单测 29。

Android 10 和 11 要求模块内的 `RadioCards` 明确返回 `LEGACY`，交叉核对两次默认数据卡首选制式与 HTTP 回执，要求两槽 USER 许可均未知。

Android 12 起在同一个单卡虚拟机中，使用模块 DEX 分别读取 `RadioCards` 的普通与恢复快照，核对卡 1 的 USER 偏好、卡 2 缺席、活动与默认数据卡，以及系统命令与原有 Java 助手的结果。活动卡和默认卡都应为卡 1 的断言仅适用于本测试镜像。HTTP `check` 必须只读且没有试用凭据，`state` 仅可为原本允许 LTE 的已核实卡给出凭据。本分支只读任务不会使用凭据。读取路径包括 `READ`、`CHECK`、`MAP`、`RECOVER_MAP` 以及下述两种选网查询。日志不记录凭据、订阅编号、绑定摘要或原始掩码。检查不产生恢复记录。另行隔离执行的虚拟卡写入和恢复结果见 [RC2 验收记录](../../docs/WORK-v6.3.0.md#虚拟单卡试切)。

Android 12 起也会检查 `MAP` 与 `RECOVER_MAP`。若系统未提供可用的物理槽拓扑，记录具体状态。`RANGES` 与 `CHECK_RANGES` 的比较基准来自独立调用 ITelephony 的读取助手。选网查询分开记录。

- 系统提供非空表时，两次读取须与参考表一致。真实空表须返回 `EMPTY`。
- 已知 API 31、32 的部分 AOSP 镜像因框架空引用无法取表，33 至 35 的部分虚拟 RIL 未完成 GET。仅在镜像版本以及独立参考读取、正常与恢复两种回执都精确匹配时，显式跳过 `NativeSelectionGET` 正向子项。其他服务错误、权限异常和意外镜像仍报错。
- 空表及上述拒读均需走实际 HTTP 处理器验证不返回试用票据或可写范围。AOSP Android 16 和 17 当前返回空表，无法代替选网写入测试。

每个镜像还会用系统 sh 实际运行独立只读脚本。AOSP 没有 Root 管理器，测试副本仅将私有目录换到该作业临时目录，结束后必须能移除空目录。

缺少 KVM、模拟器未启用加速、电话服务未就绪、助手未确认、首槽数据冲突或未真正执行测试都会报错。使用 AOSP 默认镜像，只读检查用户偏好与可见能力。不会发送切换、锁频、解锁或扫描命令。测试不会授予任何机型写入权限。

## 在专用 Linux 测试机运行

使用空闲的 x86_64 Linux 测试机，需提供可读写的 /dev/kvm。准备好 Go 1.27、JDK 17 或 21 和 Android SDK。设置 ANDROID_HOME 并让 sdkmanager 在 PATH 中可用。实际 SDK 包名见 .github/workflows/radio-kvm.yml。在仓库根目录执行以下命令。

```bash
bash tools/radio-kvm/run.sh --check
bash tools/radio-kvm/build.sh "$PWD/out/kvm"
bash tools/radio-kvm/run.sh 36 "$PWD/out/kvm"
bash tools/radio-kvm/run.sh 37.2 "$PWD/out/kvm"
```

运行器使用空闲端口 5071、5578、5579 及全新临时 AVD。模拟器启动使用 -accel on，禁用快照。只在确认模拟器名称、平台和虚拟硬件后启动调试 Root。按版本调用电话服务与 Java 助手，并通过 httptest 调用实际偏好处理器。该项不检查浏览器、网络鉴权、第二张实体 SIM 或厂商基带。应用的命令、助手与请求超时不变。

[GitHub 官方运行器说明](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#supported-runners-and-hardware-resources) · [Android 加速检查](https://developer.android.com/studio/run/emulator-acceleration)


模拟器首次启动可能先报告 SIM 就绪，随后才显示锁屏。在独立的诊断进程内，连续两次确认活动卡、默认卡及前台机主已解锁，才算完成准备。只对当前新建的 AVD 唤醒和请求关闭无密码锁屏。60 秒内准备未完成则保留失败结果。每个检查步骤只执行一次，不重试、不改变超时或解锁条件。
