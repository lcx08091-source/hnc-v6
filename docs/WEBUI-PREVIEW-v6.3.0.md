# HNC WebUI 交互预览与第二轮联审

本轮基于 `77bb96eb`（v6.3.0-alpha.1），在 `codex/webui-preview-630` 验证设计。预览采用真实 WebUI 模板和独立演示数据。版本号、更新源和稳定版均未变更。HTML 可以离线打开，不控制手机，也不能用来测试真的系统通知。

## 先试这几步

1. 从设备首页点「系统通知」。顶部铃铛仍打开告警列表，列表顶部也能进入系统通知。试发遵循已保存的发送方式。
2. 点「蜂窝网络」。首屏能看到频段、频点、PCI 和锁定状态。展开说明不会请求扫网。读取系统缓存、4G/5G 偏好和实际锁定是三种不同能力。当前没有可验证的锁定与解锁后端，界面注明「锁定未开放」。
3. 点「热点性能」。USB 自动共享和接收队列调度分别显示开关和当前状态。切换设备后用「刷新状态」检查。
4. 点「主题外观」切换风格，再切深浅模式。更细的壁纸、动效和顶部留白在设置页保留。设置搜索支持「锁频段」「锁频点」「PCI」「4G」「免打扰」「USB」等关键词。
5. 回到设备列表，展开设备即可查看完整状态和操作。总览曲线使用最近至多 30 次实际采样，遵循现有 MB/s 口径。缺读数显示破折号，只有明确读到零才显示 0.00。

## 视觉约定

参考 Google Labs 的 [Stitch 设计工作流](https://github.com/google-labs-code/stitch-skills) 和 [DESIGN.md](https://github.com/google-labs-code/design.md) 中把设计参数与使用理由写在一起的方法。HNC 沿用现有 WebView 和原生 JavaScript，未向设计服务上传项目或手机数据。

- 同一组件结构。`index.html` 的 `tool-rack` 和 `look-picker` 模板负责入口，`webroot/css/dashboard.css` 负责排版。布局、操作次序和状态语义在四种风格下保持一致。
- 液态玻璃采用蓝色渐变和高光，经典毛玻璃采用柔和紫色，极简精密保留清爽实色，赛博机甲采用深青网格和紧凑圆角。面板和控件圆角依次为 24/16、21/14、18/12、10/8 CSS 像素。上行和下行同时使用文字、箭头与不同颜色标识。
- 主操作优先占满可用宽度，首页四个快捷按钮至少高 70 CSS 像素。参考 [Android 触控区域建议](https://developer.android.com/develop/ui/compose/accessibility/api-defaults)，小屏顶栏受宽度限制。网页 CSS 像素和原生 dp 不可直接等同，仍需用真机核对边缘与状态栏。
- 320 像素时，护航的标题与上下限允许分行，分析的时间按钮不能被裁切。应用页在 540 像素及以下按两列排，之后四列。长域名与部分摘要仍可省略，完整信息在详情里核对。

## 可复现缺陷与变更

| 旧行为或复现顺序 | 处理 | 验证入口 |
|---|---|---|
| 390 像素赛博主题的上行被挤到 1 像素列，旧首页有两种不同网格 | 两列速率独立于在线数量。顶栏空间不足时先省略次要信息 | dashboard.cjs、header_layout.cjs |
| 320 像素下「30天」被裁切，护航标题只剩约 26 像素宽 | 时间段与标题换行，保留分段控件滑块的横向定位 | 移动浏览器点击和边界截图 |
| 设置搜不到锁频相关词，空白页没有提示。首页首次加载时热点功能依赖设置脚本 | 共用快捷入口和搜索结果，空结果有说明。关闭加载中的面板后不再弹回 | dashboard.cjs、settings_lazy_contract.cjs |
| 另一窗口修改通知通道后，旧面板试发会走新通道 | 新客户端试发带已见版本。过期请求返回 409，不发消息、不消耗冷却。兼容旧客户端空对象 | notifications_contract.cjs、TestNotificationTestRevision |
| 换卡、跳转系统设置或试用结束后，旧频点可能重新出现 | 失效旧结果和迟到回执，未知时效和合法的 PCI 0 分开显示 | radio_contract.cjs |
| 信号页与评估页的五分钟变化计数在窗口边界、曲线轮转后不一致。部分系统的字段空格影响偏好识别 | 变化按后一个样本时间计数，保留轮转后的有效事件。统一卡槽读取，冲突或截断时拒绝推断 | TestRadioAssessmentMatchesSignal*、TestRadioPreferenceWithSpacedRegistry |
| USB 等待插线过程中，配置被外部删除、关闭或损坏后仍可能发起一次共享 | 在慢速检查前后核实授权，撤回后会话停用，重新保存才能恢复 | TestUSBAutoRevoked* |
| 拔线、同名接口重建或队列被改后，刷新仍显示生效 | GET 只复查证据，控制循环负责恢复。恢复未核实时保留等待状态 | TestUSBAutoRefresh*、TestHotspotPerfRefresh*、TestHotspotPerfRevoked* |
| 设备列表先感知接口变化，随后到达的旧汇总可能带回旧速率 | 清空两条历史，丢弃更早的汇总请求，下一批读数重新起算 | hnc_fixes_ui.js 的 snapshot-read-order、dashboard.cjs |

## 复核方法

在仓库根目录运行，准备 Node、Playwright、Chromium、Python 和仓库支持的 Go 工具链。`CHROMIUM_PATH` 指向浏览器，`NODE_PATH` 指向 Playwright。压缩只对临时副本执行。

```sh
node tools/ui_mock/build.js /tmp/HNC-WebUI.html
node test/js/dashboard.cjs /tmp/HNC-WebUI.html
node test/js/header_layout.cjs /tmp/HNC-WebUI.html
node test/js/layout621.cjs .
node test/js/hnc_fixes_ui.js .
node test/js/device_flow.cjs /tmp/HNC-WebUI.html
node test/js/power_poll.js
node test/js/radio_signal.cjs
sh test/unit/test_webui_v6.sh
sh bin/ci_preflight.sh
sh bin/version_consistency_check.sh
python3 -Bu test/js/run_contracts.py --ref HEAD --out "$(mktemp -d)"
(cd daemon/hnc_httpd && go vet ./... && go test -race -count=1 ./...)
work=$(mktemp -d)
cp -R webroot "$work/"
node tools/webui/minify.cjs "$work/webroot"
HNC_TEST_WEBROOT="$work/webroot" HNC_TEST_PACKAGED=1 node test/js/settings_lazy_contract.cjs
```

联动测试让 Chromium 的请求进入实际 Go 处理函数，电话、通知投递和网卡使用受控替身。压缩版测试还走真实静态资源路由。离线演示和 Linux 测试均不能证明 Android 的最终效果。

真机步骤沿用 [Android 验收与恢复](ANDROID-v6.3.0.md)，再核对本轮几处入口。用小屏和大字体分别操作四套主题，核对安全区、滚动、横屏和返回键。两窗口分别改通道并试发，旧面板应提示重读，通知栏不应收到旧窗口发出的消息。换卡或切换数据网络后确认旧小区和速率已清空。拔线后刷新共享状态，再关闭性能模式并核对原始接收队列。若有异常，先停用对应开关，按指南恢复。反馈只需时间、系统及管理器版本、动作与脱敏结果，避免上传原始小区、订阅或设备标识。

## 本轮实际结果

- 源码检查点为 `f0e0b46f`（后端）、`5884cc6d`（界面联动）、`234a0357`（接口切换和回归）。后续仅补本文。测试环境为 Linux x86_64、Go 1.27.5、Node 24.22.3、Playwright 1.62.1 和 Chromium 156.0.8078.79。
- 从 `234a0357` 归档运行 16 组 Chromium 与 Go 联动，16 组通过。59 个独立前端检查和 39 项设备、限速、配置等流程通过。首次执行旧测试时有两个测试状态对象缺少新增的上行历史，已同步初始化并增加切网断言。新增断言在修复前复现旧接口曲线残留。
- 四种主题 × 两种明暗 × 320、360、390、460、481 像素，三页共 120 张截图、640 次目标检查。40 组都能点击「30天」。另验 540/541 像素边界、18 种宽度的玻璃顶栏、小屏大字体和两种动效设置。页面打开、切主题和通知面板已在离线无持久存储的 Chromium 环境核验。
- 压缩副本的 HTTP 首屏脚本为 695711 字节，预算为 700000 字节，余量较小。压缩版静态路由、设置懒加载、断线恢复和管理器控制模拟通过。源码预检和版本检查无失败，警告来自未随源码附带的构建文件、打包时注入的文档占位符及更新日志中的历史文本。
- `daemon/hnc_httpd` 的 `go vet ./...` 与 `go test -race -count=1 ./...` 通过。主包耗时 428.420 秒，`internal/webasset` 没有独立测试文件。完整竞态测试后仅调整前端和测试，Go 源码未变化。Linux 宿主构建、从稳定版 6.2.0 升级与回退、模拟卸载、JVM 的 USB 助手测试通过。
- 本轮不生成供安装的 Android 模块，不切换 Dev 或稳定版。Android Root、实际运营商和双卡驻留、真实通知可见性、USB 对端联网、队列调优效果及功耗仍待真机验证。已有的 Shell 通知截图只证明那次手动测试在该机可见。
