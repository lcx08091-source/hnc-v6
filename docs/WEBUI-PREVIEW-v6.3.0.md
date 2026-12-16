# HNC WebUI 交互预览与第二轮联审

本轮基于 `77bb96eb`（v6.3.0-alpha.1），在 `codex/webui-preview-630` 验证设计。预览采用真实 WebUI 模板和独立演示数据。版本号、更新源和稳定版均未变更。HTML 可以离线打开，不控制手机，也不能用来测试真的系统通知。

## 第二版交互预览

从 `a14d30ef` 继续改进。页面与交互在 `d5bce8ca` 调整，`6f6308e0` 修复设置页壁纸模式的样式覆盖并补充验证。沿用 v6.3.0-alpha.1 的数据契约。

1. 首页从顶栏直接进入热点概览和设备列表。速率单位是 MB/s，策略上限是 Mbps。趋势使用最近至多 30 次实际采样，缺读数显示破折号，只有明确读到零才显示 0.00。异常提醒可点进护航或隐私安检。窄屏下点开设备可读完整地址和应用详情。
2. 点顶栏信号，读三项指标、趋势、主辅载波及 PCI、频点。补充信息在同页「更多参数与干扰估算」。点右上角「蜂窝网络」进入评估与偏好，也可从设置首屏直接打开。读取系统缓存、4G/5G 偏好与实际锁定是三种不同能力。锁定与解锁后端尚未开放。
3. 点铃铛查看告警或进入「系统通知」。试发遵循已保存的发送方式。设备列表的「操作」里可打开 USB 共享与热点性能。
4. 设置首屏可直接进入「蜂窝网络」「系统通知」「共享与性能」「主题外观」。搜索支持「锁频段」「锁频点」「PCI」「4G」「免打扰」「USB」等关键词。「壁纸与动效」展开后直接调整壁纸、动效与顶部留白。液态玻璃配方只在该主题显示。
5. 试用高饱和壁纸时，先看顶栏按钮边界，再看设备名称、IP、应用与上下行读数。反复切换横竖屏，检查筛选、设置搜索、分组和输入内容是否保留。顶部留白只在当前浏览器生效。

## 视觉约定

参考 Google Labs 的 [Stitch 设计工作流](https://github.com/google-labs-code/stitch-skills) 和 [DESIGN.md](https://github.com/google-labs-code/design.md) 中把设计参数与使用理由写在一起的方法。HNC 沿用现有 WebView 和原生 JavaScript，未向设计服务上传项目或手机数据。

- 同一组件结构。`index.html` 的 `tool-rack` 和 `look-picker` 模板负责入口，`webroot/css/dashboard.css` 负责排版。布局、操作次序和状态语义在四种风格下保持一致。
- 液态玻璃使用透出背景的浅色或深色表面，经典毛玻璃使用紫色强调，极简精密保留清爽实色，赛博机甲采用青色强调和紧凑圆角。面板和控件圆角依次为 24/16、21/14、18/12、10/8 CSS 像素。上行和下行同时使用文字、箭头与不同颜色标识。
- 设置直达项整行可点，移动端默认行高至少 52 CSS 像素。参考 [Android 触控区域建议](https://developer.android.com/develop/ui/compose/accessibility/api-defaults)，小屏顶栏受宽度限制。网页 CSS 像素和原生 dp 不可直接等同，仍需用真机核对边缘与状态栏。
- 320 像素时，护航的标题与上下限允许分行，分析的时间按钮不能被裁切。应用页在 540 像素及以下按两列排，之后四列。长域名与部分摘要仍可省略，完整信息在详情里核对。

## 第二版缺陷与验证

| 复现条件 | 根因与修改 | 验证入口 |
|---|---|---|
| 绿叶蓝天壁纸下，读数和地址难以辨认，按钮底色挤在一起 | 旧样式按壁纸区域改写前景色，速率区又强制使用蓝底。按卡片材质提供文字色、读数色和细边，保留按钮热区，移除相邻独立底块 | dashboard.cjs、header_layout.cjs、手动对照截图 |
| 手机宽度切到双栏再切回，筛选栏消失，设置搜索可能丢失 | 切页表过早保存渲染函数，绕开后续筛选和搜索。改为在重绘时查询当前函数 | dashboard.cjs，390 → 1180 → 390，检查筛选和 PCI 搜索 |
| 入口重复，分组折叠文字受其他分组影响 | 移除首页四宫格，设置改为整行直达，按当前可见分组同步折叠状态。将设置分组排除在历史壁纸直角规则外 | dashboard.cjs、layout621.cjs、settings_lazy_contract.cjs |
| 载波参数横向截断，信号页存在重复读数、装饰进度条 | 改为紧凑载波行，保留信号采样、展开、刷新和关闭。未报告与合法零值分别处理 | radio_signal.cjs、dashboard.cjs、radio_contract.cjs |

## 第一版延续的缺陷修复

| 旧行为或复现顺序 | 处理 | 验证入口 |
|---|---|---|
| 390 像素赛博主题的上行被挤到 1 像素列，旧首页有两种不同网格 | 两列速率独立于在线数量。顶栏空间不足时先省略次要信息 | dashboard.cjs、header_layout.cjs |
| 320 像素下「30天」被裁切，护航标题只剩约 26 像素宽 | 时间段与标题换行，保留分段控件滑块的横向定位 | 移动浏览器点击和边界截图 |
| 设置搜不到锁频相关词，空白页没有提示。首页首次加载时热点功能依赖设置脚本 | 设置直达行兼作搜索结果，空结果有说明。关闭加载中的面板后不再弹回 | dashboard.cjs、settings_lazy_contract.cjs |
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
node test/js/express_roster.cjs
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

## 第二版实际结果

- 从 `6f6308e0` 归档运行前后端联动，16 组全部通过。宿主为 Linux x86_64、Go 1.27.5、Node 24.22.3、Playwright 1.62.1 和 Chromium 156.0.8078.79。此轮没有更改 Go 代码，完整 Go 单测与真机测试没有重跑。
- `device_flow.cjs` 的 39 项交互检查通过。首次运行在读数恢复时遇到旧的「已更新」文案断言。新版改用「刚刚更新」或「N 秒前更新」，测试现在检查完整的时间与刷新模式，并断言缓存和错误标记已经清除。完整重跑通过。
- `dashboard.cjs` 在 320 像素无壁纸和 390 像素双色测试壁纸下实点四主题与深浅色，验证搜索、筛选、直达行、状态缺样和跨屏重绘。顶栏 18 种宽度、窄屏大字体、安全区与两种动效设置通过。离线无存储预览可启动，打开系统通知后可切换主题，没有外部请求。
- 在 390 × 764 Chromium 视口使用自制绿叶蓝天壁纸，壁纸模糊和压暗均为 0。滚动至设备列表，取计算文字色与隐藏文字后截图背景的估算对比度中位数。浅色上行读数由 1.44 提升至 5.62，下行由 2.53 提升至 5.95，地址由 3.07 提升至 7.08。用于同一测试场景的相对比较，未覆盖所有壁纸或字体。
- `radio_signal.cjs`、`express_roster.cjs`、`hnc_fixes_ui.js`、`power_poll.js` 和 `test_webui_v6.sh` 通过。压缩副本的默认 HTTP 页面脚本为 681823 字节，保持在 700000 字节预算内。压缩版设置懒加载与故障恢复通过。预检和版本检查为 0 失败，分别有 4 和 2 项警告，涉及缺少打包阶段构建的二进制、历史更新日志文本与文档占位符。
- 交付预览 `HNC-WebUI-2.html` 的 SHA-256 为 `39182fa2cec400883257412c3a6e0d19f2bd852738b48e1c704552c93e2ff385`。解压前端源码包后独立重建，除两处自动记录的构建时间外内容相同。离线预览不能验证 Android WebView 的实际合成效果、通知可见性、蜂窝网络偏好、锁定能力或真机限速。

## 第一版历史结果

- 源码检查点为 `f0e0b46f`（后端）、`5884cc6d`（界面联动）、`234a0357`（接口切换和回归）。后续仅补本文。测试环境为 Linux x86_64、Go 1.27.5、Node 24.22.3、Playwright 1.62.1 和 Chromium 156.0.8078.79。
- 从 `234a0357` 归档运行 16 组 Chromium 与 Go 联动，16 组通过。59 个独立前端检查和 39 项设备、限速、配置等流程通过。首次执行旧测试时有两个测试状态对象缺少新增的上行历史，已同步初始化并增加切网断言。新增断言在修复前复现旧接口曲线残留。
- 四种主题 × 两种明暗 × 320、360、390、460、481 像素，三页共 120 张截图、640 次目标检查。40 组都能点击「30天」。另验 540/541 像素边界、18 种宽度的玻璃顶栏、小屏大字体和两种动效设置。页面打开、切主题和通知面板已在离线无持久存储的 Chromium 环境核验。
- 压缩副本的 HTTP 首屏脚本为 695711 字节，预算为 700000 字节，余量较小。压缩版静态路由、设置懒加载、断线恢复和管理器控制模拟通过。源码预检和版本检查无失败，警告来自未随源码附带的构建文件、打包时注入的文档占位符及更新日志中的历史文本。
- `daemon/hnc_httpd` 的 `go vet ./...` 与 `go test -race -count=1 ./...` 通过。主包耗时 428.420 秒，`internal/webasset` 没有独立测试文件。完整竞态测试后仅调整前端和测试，Go 源码未变化。Linux 宿主构建、从稳定版 6.2.0 升级与回退、模拟卸载、JVM 的 USB 助手测试通过。
- 本轮不生成供安装的 Android 模块，不切换 Dev 或稳定版。Android Root、实际运营商和双卡驻留、真实通知可见性、USB 对端联网、队列调优效果及功耗仍待真机验证。已有的 Shell 通知截图只证明那次手动测试在该机可见。
