# HNC V6 WebUI 视觉审核版

基线为 `889920e3`，版本仍为 `v6.3.0-alpha.3`。本次工作位于本地分支 `codex/webui-optical-review`。审核包包含前端、构建工具及验证材料，不包含安装包或可执行的网络服务。

## 在手机上审核

1. 将 `HNC-WebUI-Rebuild-Preview.html` 保存到本地，用支持 JavaScript 的浏览器打开。单文件内含样式、字体、图标、绘图引擎和演示数据。无需连接热点、安装模块或开启 Root。部分聊天应用的文件预览器不执行脚本。
2. 首次打开使用液态玻璃、浅色、棱镜色散和 38% 浓度。点顶栏「调试」，先「暂停数据」，再切换主题、模式和配方。也可以按正式操作路径从「设置 → 主题外观」进入。预览保留生产端的设置入口和页面。
3. 试着拖动底栏选中块，在两项中间反向拖动，或者在吸附完成前重新按住。上下滚动列表，观察设备名称和图标经过玻璃底栏时的变化。横向拖动速率图查看采样点。
4. 展开设备，试填限速、延迟、抖动、丢包，再切到「应用与配额」调整单应用或月配额。手机使用行内详情，宽屏同时显示名单和详情。模拟限速输入沿用 MB/s，业务层按 Mbps 存储，换算倍率为 8。
5. 从「调试 → 预览」恢复数据或确认重置模拟数据。重置会重载演示，清除当前内存中的设备和规则改动，已保存的外观偏好与预设独立保留。

### 比较材质

「调试 → 预览」可以导入本地照片，也可切换灰底、黑白网格、彩色斜纹和高饱和背景。默认山水场景是程序绘制的单张动态背景。照片只在本地解码。原图的亮暗与细节密度会影响衬底浓度。检查微模糊时先将设置中的壁纸景深调到 0，避免混入全局壁纸虚化。

「光学」提供模糊、不透明度、厚度、折射、色散、高光、Fresnel、边缘范围、饱和度、亮度、阴影、曲率和圆角。「动效」提供速度、刚度、阻尼、透镜形变和放大。调节器可移到顶部，点「完成」隐藏。除半径等有明确单位的数值外，主要使用相对配方的倍率。玻璃浓度另行控制。各主题不适用的控件会禁用。

「预设」可恢复默认光学与动效、命名保存、读取、导入及导出。导出格式为 `HNC-visual/1`，只含主题、模式、配方、浓度和 18 个数值，不包含壁纸、设备或网络配置。附带的三个 JSON 通过面板实际导出，保持其他数值相同，靠 `recipe` 选择引擎截面。可在手机调好后直接回传 JSON。最多保留 32 个命名预设。存储受限的浏览器只能在本次会话保存，建议及时导出。系统文件选择、下载和长期存储权限取决于实际打开 HTML 的应用。

## 设计判断与代码结构

旧入口在页面内累积了六千多行结构与样式，和基础、Apple、液态、仪表盘样式多次为相同控件赋值。壁纸虚化、表面滤镜和内容可读性互相牵制。旧顶栏、导航和部分诊断组件依赖不同年代的层叠顺序，删掉一层就可能丢失布局。四种外观也共享了太多卡片与图表结构。

本次移除入口内联样式块和旧 `apple.css`。入口保留首帧偏好脚本、模板、页面宿主和资源顺序。通用业务控件及部分动态行内数值仍在原模板内，便于继续用已有选择器、焦点、草稿与事件委托。

| 文件 | 责任 |
| --- | --- |
| `base.css`、`components.css`、`dashboard.css`、`diagnostics.css` | 排版及滚动宿主、共用控件、业务布局、限速核验及 JSON 健康报告 |
| `navigation.css`、`fx.js`、`main.js`、`sheets.js` | 按压、标题收起、弹簧与动画偏好、导航手势、壁纸和弹层 |
| `liquid.css`、`liquid.js`、`optics.js`、`hyalite.js` | 悬浮导航、并排速率、叠加双线图、程序山景、材质分派及光学合成 |
| `frosted.css`、`frosted.js` | 多级饱和与模糊、缎面噪点、分组名单、双行速率与各自的曲线 |
| `precision.css`、`precision.js` | 窄行、分隔线、无衬线与等宽数字、表格式设备列表、紧凑采样图 |
| `cyber.css`、`cyber.js` | 仪表刻度、原创数字字形、切角面板、状态条与分段导航 |
| `devices.js`、`apps.js`、`stats.js` | 复用业务数据，向当前主题分派图表、应用类别图标与统计色板 |
| `core.js`、`settings.js`、`settings_panel.js`、`vector_v6.js`、`radio.js` | 沿用生产状态、请求契约、按需加载、权限与核验流程。设置面板同步外观控件及诊断读数 |
| `json-health.html` | 生产独立诊断页。预览只提取无请求的报告渲染器，放入共用抽屉 |

各主题使用独立样式作用域与图表实现，共享业务 DOM 和多数表单。为兼容历史偏好，极简精密沿用 `default`，赛博沿用 `cyber`，两套玻璃沿用 `liquid` 配合 `glass_mode`。正式入口尊重既有偏好。未更改网络策略、命令、授权门槛、服务路由语义或发行版本。HTTP 端只更新了静态资源清单，安装包预检也跟随清单更新。在整仓集成时需同时更新静态文件并重建服务，否则旧服务无法返回新增文件。

### 参考与实现边界

本轮没有用户上传的参考截图。设计时查看了 [Apple Newsroom 的 Liquid Glass 官方图片与介绍](https://www.apple.com/newsroom/2025/06/apple-introduces-a-delightful-and-elegant-new-software-design/)，重点观察媒体控制按钮、悬浮条、锁屏数字、窗口层级以及背景透色。未使用 Apple 图片、应用图标或专有渲染代码。应用列表采用本地绘制的类别图标。

支持的 Chromium 通过 SVG 背景滤镜采样实际已合成背景，按圆角距离场估算法线、折射、边缘 RGB 位移和环境反射。中心保留低半径柔化。前景独立绘制。导航的弹簧位置、速度与触压会改变透镜形变及光学参数，弹层关闭可以打断。玻璃融合采用连续形变与视觉叠合，没有实现任意组件间的三维流体模拟。统计数字使用透镜容器，字形自身保持清晰。

合成边界外、被裁切或屏幕外的内容无法采样，嵌套表面可能只读到父层内的内容。回退路径使用普通 CSS 柔化，无法保证具有同样的折射或色散。独立健康页内置壁纸采用对应色调的简化背景。更多参数与安全上限见[光学附录](webui-optics.md)，模拟数据口径和隔离机制见[模拟附录](webui-simulation.md)。

## 构建与复测

解压源码后进入包含 `webroot` 的目录。构建只依赖 Node.js 内置模块。源码包内的 `integration-static-assets.patch` 用于向完整基线仓库同步 Web 服务及打包清单，单独生成 HTML 不需要应用补丁。

```sh
node tools/ui_mock/build.js HNC-WebUI-Rebuild-Preview.html
```

可选设置 `SOURCE_DATE_EPOCH=1797516643` 复现本次打包时间。测试环境使用 Node 24、Playwright、Python 3.12 和 Chromium 156。光学测量另需 NumPy 与 Pillow，录屏需要 FFmpeg，数字字形再生需要 fontTools。测试工具只在开发阶段使用。

```sh
export CHROMIUM_PATH=/usr/bin/chromium
P=HNC-WebUI-Rebuild-Preview.html
node tools/ui_mock/check_simulation.js "$P"
node tools/ui_mock/check_control.js webroot
node tools/ui_mock/check.js "$P" review/flows
python tools/ui_mock/check_lab.py "$P" review/presets
python tools/ui_mock/check_motion.py "$P"
python tools/ui_mock/check_optics.py --dpr 3 --out review/optics
python tools/ui_mock/capture_review.py "$P" wall review/gallery
python tools/ui_mock/check_matrix.py "$P" wall review/matrix
python tools/ui_mock/check_matrix.py "$P" wall review/grid --skins liquid --scenes grid
python tools/ui_mock/record.py "$P" review/interaction.mp4 --wall wall/night.jpg --dark --tint 32
```

图片测试可自行提供名为 `clouds.jpg`、`forest.jpg`、`night.jpg`、`portrait.jpg`、`fern.jpg` 的五张本地照片，配方对照另用 `lake.jpg`。本轮照片来自 Unsplash，仅以测试实拍画面出现，未打入程序。对应来源为[云](https://images.unsplash.com/photo-1601297183305-6df142704ea2)、[森林](https://images.unsplash.com/photo-1441974231531-c6227db76b6e)、[夜景](https://images.unsplash.com/photo-1519501025264-65ba15a82390)、[人物](https://images.unsplash.com/photo-1534528741775-53994a69daeb)、[蕨叶](https://images.unsplash.com/photo-1497250681960-ef046c08a56e)及[湖面](https://images.unsplash.com/photo-1470770841072-f978cf4d019e)。原 Hyalite 许可保留在 `webroot/LICENSE-hyalite` 与脚本头部。

## 审核材料与验证结果

### 在手机上看实拍

`HNC-Visual-Review.html` 是单独的截图阅读器。打开后左右拖动分界线比较两种配方。切换「新旧对照」即可在同一个位置比较五个页面。四套主题、壁纸和控件分组提供滚动浏览。交互与参数调整请打开主文件 `HNC-WebUI-Rebuild-Preview.html`。

阅读器采用 WebP，四张预览拼图采用 JPEG。两者适合查看整体构图，判断亚像素色散时应使用截图包内的原始 PNG。`HNC-Optics.png` 是独立光学测试靶的同位置原始局部裁切。测试靶刻意移除了业务界面的底色与阴影。影像记录不代表每台手机都会呈现相同的颜色或滤镜结果。

- `HNC-Screenshots.zip` 内有四主题 × 两模式 × 五主页面的 40 张实拍、22 张壁纸场景、6 张同一湖面配方实拍、7 张控件与弹层、5 张旧版以及独立诊断页、限速核验和光学验证材料。旧版直接从基线预览渲染，两版的设备样本和流量模型不同。新图库用同一次暂停的快照比较主题与配方。
- `HNC-Viewport-Matrix.zip` 含 518 张独立截图及检查结果。尺寸为 320 × 720、360 × 800、390 × 844、412 × 915、430 × 932、1024 × 768、915 × 412。设备页每套主题都覆盖深浅模式、无外加壁纸、纯色、彩色斜纹、高饱和、天空、森林、夜景、人物和密集纹理。液态额外检查黑白网格。该矩阵覆盖设备页，其他页面采用独立流程与重点视口复测。
- `HNC-Interaction.mp4` 记录夜景壁纸下的设备展开、滚动、底栏拖动、五页切换与抽屉。使用 Chromium 实际合成的连续帧，390 × 844，412 帧，按 25 帧/秒编码。录制时采用受控时钟保证手势采样，不能据此推断实际设备帧率。

复建截图阅读器时，将五张旧版 PNG 按主页面路由名放入 `review/gallery/before`，先运行上文的截图命令，再执行以下命令。此步骤使用 ImageMagick 的 `convert`。

```sh
node tools/ui_mock/review_gallery.js review/gallery HNC-Visual-Review.html
```

### 已验证

- Chromium 桌面版启用移动视口与触控。两轮矩阵检查及人工抽查后，最新一轮未报告页面横向溢出、标题栏和底栏越界、空白路由或底栏滤镜缺失。另在 18 种宽度验证四套主题的顶栏命中、状态标记和点击遮挡。自动几何断言无法证明任意壁纸下的文字都达到目标对比度。
- 真实触控事件覆盖四主题拖动、取消、反向吸附、编辑时隐藏导航、28 px 底部安全区、键盘和减少动态效果。设备操作回归通过 39 组检查，另核对了分析页切换、离线与断开、告警、应用优先、设置按需加载、键盘避让、草稿保留及外观持久化。
- Chromium 通过拦截仅提供本地 HTML，另外使用禁用网络且不可用本地存储的沙箱。模拟回归针对 Root 读取设置了会直接报错的探针。已实测暂停、恢复、动态上下线、上下行求和、流量与配额、三份参数导出、导入和异常参数拒绝。程序启动时没有加载外部依赖。JSON 健康报告在模拟环境中使用内存数据，真实页面的返回、失败、未授权及下载路径用拦截回包测试。
- 从代码提交 `440b151c` 生成 Git 归档，运行 `python test/js/run_contracts.py --ref 440b151c --out review/contracts`。Go 竞态检测构建及 16/16 组 Chromium 与真实 Go 处理函数的隔离联测通过，包含首轮超时的热点、设备合并、通知、蜂窝网络及首次断言失败的设置加载。运行需要完整仓库。逐项报告位于截图包的 `tests/acceptance/contracts/index.md`。
- Go 静态资源、版本化缓存与压缩检查通过。前端 19 项回归及打包预检 4 项通过。Android ARM64 产物只作为临时打包测试夹具，直包及外层包两项检查通过，没有生成发行版本。
- 并发截图期间曾出现页面载入与点击超时，一次护航按需加载反馈断言失败，另有一次切换后首帧内容不全。分开复测后通过，未确定后两项首次异常的根因。验收材料来自本轮迭代中的分项测试和复测，包含修正后的高对比壁纸及诊断页复拍。

### 尚待验证或未实现

本环境的受管浏览器阻止直接导航到本地 `file://`，且没有 Android 真机。离线测试验证了单文件内容与传输隔离，尚不能覆盖具体文件管理器对 `file://` 和 `content://` 的处理、真实 WebView 的文件选择与保存权限。请优先在目标 Chromium WebView 验证以下项目。

- 观察底栏背后的文本与高对比背景移动时是否发生裁切、叠层污染、色闪或滤镜失效。部分浏览器能解析 SVG 语法，却未必会实际合成该滤镜。
- 验证拖动中断、振动、系统返回手势、输入法、横竖屏切换和全面屏安全区。高分辨率下连续更换壁纸、切换主题及长列表滚动的 GPU 占用、温升和帧率尚未实测。
- 没有在真实热点、Root、内核队列、防火墙或蜂窝硬件上下发命令。联测仅使用隔离进程和回执。实际管控效果、固件支持与权限仍由原有后端决定。
