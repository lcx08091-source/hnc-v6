# HNC V6 WebUI 视觉审核版

本轮从上一版审核提交 `751fcef9` 继续，版本仍为 `v6.3.0-alpha.3`。本次工作位于本地分支 `codex/liquid-continuity-review`。审核包包含前端、构建工具及验证材料，不包含安装包或可执行的网络服务。

## 在手机上审核

1. 将 `HNC-WebUI-Rebuild-Preview.html` 保存到本地，用支持 JavaScript 的浏览器打开。单文件内含样式、字体、图标、绘图引擎和演示数据。无需连接热点、安装模块或开启 Root。部分聊天应用的文件预览器不执行脚本。
2. 附带雪山壁纸的审核文件在没有已保存偏好时使用液态玻璃、深色、棱镜色散和 38% 浓度。点顶栏「调试」，先「暂停数据」，再切换主题、模式和配方。也可以按正式操作路径从「设置 → 主题外观」进入。预览保留生产端的设置入口和页面。
3. 试着拖动底栏选中块，在两项中间反向拖动，或者在吸附完成前重新按住。上下滚动列表，观察设备名称和图标经过玻璃底栏时的变化。横向拖动速率图查看采样点。
4. 液态玻璃下点「操作」可找到规则模板和省电体检。展开设备，试填限速、延迟、抖动、丢包，再切到「应用与配额」调整单应用或月配额。手机使用行内详情，宽屏同时显示名单和详情。模拟限速输入沿用 MB/s，业务层按 Mbps 存储，换算倍率为 8。
5. 从「调试 → 预览」恢复数据或确认重置模拟数据。重置会重载演示，清除当前内存中的设备和规则改动，已保存的外观偏好与预设独立保留。

### 比较材质

「调试 → 预览」可以导入本地照片，也可切换灰底、黑白网格、彩色斜纹和高饱和背景。「默认背景」是按视口与深浅模式绘制的曲面色带。「雪山暮色」取自用户提供的 HTML，只在私有审核包中使用，不作为生产素材分发。照片只在本地解码。原图的亮暗与细节密度会影响衬底浓度。检查微模糊时先将设置中的壁纸景深调到 0，避免混入全局壁纸虚化。

点「光学 → 在壁纸上拖动试镜」可在没有文字的壁纸上比较圆形和长条形的折射，返回后页面保留所选配方。

「性能」提供自动和轻量两档以及 8 秒自测。自测时正常滚动或拖动，完成后再次打开面板查看最近两次结果。可导出回调间隔以辅助定位手机上的长帧。

「光学」提供模糊、不透明度、厚度、折射、色散、高光、Fresnel、边缘范围、饱和度、亮度、阴影、曲率和圆角。「动效」提供速度、刚度、阻尼、透镜形变和放大。调节器可移到顶部，点「完成」隐藏。除半径等有明确单位的数值外，主要使用相对配方的倍率。玻璃浓度另行控制。各主题不适用的控件会禁用。

「预设」可恢复默认光学与动效、命名保存、读取、导入及导出。导出格式为 `HNC-visual/1`，只含主题、模式、配方、浓度和 18 个数值，不包含壁纸、设备或网络配置。附带的三个 JSON 通过面板实际导出，保持其他数值相同，靠 `recipe` 选择引擎截面。可在手机调好后直接回传 JSON。最多保留 32 个命名预设。存储受限的浏览器只能在本次会话保存，建议及时导出。系统文件选择、下载和长期存储权限取决于实际打开 HTML 的应用。

## 设计判断与代码结构

旧入口在页面内累积了六千多行结构与样式，和基础、Apple、液态、仪表盘样式多次为相同控件赋值。壁纸虚化、表面滤镜和内容可读性互相牵制。旧顶栏、导航和部分诊断组件依赖不同年代的层叠顺序，删掉一层就可能丢失布局。四种外观也共享了太多卡片与图表结构。

本次移除入口内联样式块和旧 `apple.css`。入口保留首帧偏好脚本、模板、页面宿主和资源顺序。通用业务控件及部分动态行内数值仍在原模板内，便于继续用已有选择器、焦点、草稿与事件委托。

| 文件 | 责任 |
| --- | --- |
| `base.css`、`components.css`、`dashboard.css`、`diagnostics.css` | 排版及滚动宿主、共用控件、业务布局、限速核验及 JSON 健康报告 |
| `navigation.css`、`fx.js`、`main.js`、`sheets.js` | 按压、标题收起、弹簧与动画偏好、导航手势、壁纸和弹层 |
| `liquid.css`、`liquid.js`、`optics.js`、`hyalite.js` | 悬浮导航、并排速率、叠加双线图、曲面色带、材质分派及光学合成 |
| `frosted.css`、`frosted.js` | 多级饱和与模糊、缎面噪点、分组名单、双行速率与各自的曲线 |
| `precision.css`、`precision.js` | 窄行、分隔线、无衬线与等宽数字、表格式设备列表、紧凑采样图 |
| `cyber.css`、`cyber.js` | 仪表刻度、原创数字字形、切角面板、状态条与分段导航 |
| `devices.js`、`apps.js`、`stats.js` | 复用业务数据，向当前主题分派图表、应用类别图标与统计色板 |
| `core.js`、`settings.js`、`settings_panel.js`、`vector_v6.js`、`radio.js` | 沿用生产状态、请求契约、按需加载、权限与核验流程。设置面板同步外观控件及诊断读数 |
| `json-health.html` | 生产独立诊断页。预览只提取无请求的报告渲染器，放入共用抽屉 |

各主题使用独立样式作用域与图表实现，共享业务 DOM 和多数表单。为兼容历史偏好，极简精密沿用 `default`，赛博沿用 `cyber`，两套玻璃沿用 `liquid` 配合 `glass_mode`。正式入口尊重既有偏好。未更改网络策略、命令、授权门槛、服务路由语义或发行版本。HTTP 端只更新了静态资源清单，安装包预检也跟随清单更新。在整仓集成时需同时更新静态文件并重建服务，否则旧服务无法返回新增文件。

### 参考与实现边界

在前两轮研究的基础上，本轮按两段操作录屏校准了滑动时的透光、底栏形变与切页节奏。详见[第三轮变更与实测](webui-continuity.md)。静止的主要控件通过 WebGL 2 折射壁纸，出现文字与滚动内容的底栏由浏览器合成。触摸时为小透镜单独开启位移。设备列表使用一组分隔行，信息更新时仅修补相应读数或配额，结构变化仍走原有渲染流程。详细参数、真实采样范围、滚动时的差别及实验结果见[光学附录](webui-optics.md)。数据口径与隔离机制见[模拟附录](webui-simulation.md)。

## 构建与复测

解压源码后进入包含 `webroot` 的目录。单文件构建只依赖 Node.js 内置模块。第二条命令使用私有审核包中的照片，也可以换成自己的 WebP 文件。

```sh
node tools/ui_mock/build.js standard.html
SOURCE_DATE_EPOCH=1797558279.456 node tools/ui_mock/build.js --photo=review/peak.webp HNC-WebUI-Rebuild-Preview.html
```

测试环境使用 Node 24、Playwright、Python 3.12 和 Chromium 156。光学测量另需 NumPy 与 Pillow，录屏需要 FFmpeg，数字字形再生需要 fontTools。测试工具只在开发阶段使用。

```sh
export CHROMIUM_PATH=/usr/bin/chromium
P=HNC-WebUI-Rebuild-Preview.html
node tools/ui_mock/check_simulation.js "$P"
node tools/ui_mock/check_control.js webroot
node tools/ui_mock/check.js "$P" review/flows
python tools/ui_mock/check_lab.py "$P" review/presets
python tools/ui_mock/check_motion.py "$P"
python tools/ui_mock/check_optics.py --preview "$P" --dpr 2 --background wall/forest.jpg --out review/optics
python tools/ui_mock/capture_review.py "$P" wall review/gallery
python tools/ui_mock/check_matrix.py "$P" wall review/matrix
python tools/ui_mock/check_matrix.py "$P" wall review/grid --skins liquid --scenes grid
python tools/ui_mock/record.py "$P" review/interaction.mp4 --wall review/peak.webp --dark --tint 38 --fps 30 --dpr 2
```

图片测试可自行提供名为 `clouds.jpg`、`forest.jpg`、`night.jpg`、`portrait.jpg`、`fern.jpg` 的五张本地照片，配方对照另用 `lake.jpg`。本轮照片来自 Unsplash，仅以测试实拍画面出现，未打入程序。对应来源为[云](https://images.unsplash.com/photo-1601297183305-6df142704ea2)、[森林](https://images.unsplash.com/photo-1441974231531-c6227db76b6e)、[夜景](https://images.unsplash.com/photo-1519501025264-65ba15a82390)、[人物](https://images.unsplash.com/photo-1534528741775-53994a69daeb)、[蕨叶](https://images.unsplash.com/photo-1497250681960-ef046c08a56e)及[湖面](https://images.unsplash.com/photo-1470770841072-f978cf4d019e)。旧版 Hyalite 的许可保留在 `webroot/LICENSE-hyalite` 与 `THIRD_PARTY_NOTICES.md`。本轮未把雪山照片写入生产源码。

## 测试边界

在桌面 Chromium 中用离线请求拦截提供实际单文件。在同一浏览器实测五个主页面、长列表、输入、弹层、光学图案、切换主题、图形上下文丢失与恢复、动态模拟和预设导入导出。触控脚本测量 Chrome 合成器的帧展示事件，复测命令如下。

```sh
python tools/ui_mock/check_performance.py before.html reference.html "$P" --wallpaper wall/forest.jpg --wall-only --runs 3 --out review/forest.json
```

交互录像采用固定时间步推进页面与动画，再用实际浏览器画面编码，用于观察运动路径。机器负载下的性能以独立测试为准。旧版和参考版文件是独立的比较输入，未纳入生产目录。

### 尚待验证或未实现

本环境的受管浏览器阻止直接导航到本地 `file://`，且没有 Android 真机。离线测试验证了单文件内容与传输隔离，尚不能覆盖具体文件管理器对 `file://` 和 `content://` 的处理、真实 WebView 的文件选择与保存权限。请优先在目标 Chromium WebView 验证以下项目。

- 观察底栏背后的文本与高对比背景移动时是否发生裁切、叠层污染、色闪或滤镜失效。部分浏览器能解析 SVG 语法，却未必会实际合成该滤镜。
- 验证拖动中断、振动、系统返回手势、输入法、横竖屏切换和全面屏安全区。高分辨率下连续更换壁纸、切换主题及长列表滚动的 GPU 占用、温升和帧率尚未实测。
- 没有在真实热点、Root、内核队列、防火墙或蜂窝硬件上下发命令。联测仅使用隔离进程和回执。实际管控效果、固件支持与权限仍由原有后端决定。
