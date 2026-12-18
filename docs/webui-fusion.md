# HNC WebUI · 融合布局

## 手机上怎样看

解压后在浏览器打开 `HNC-Fusion.html`。这份预览从液态玻璃、融合布局、分层玻璃、清透浓度和棱镜色散开始。内置两张壁纸，默认浅色「林间晴空」。点右上角明暗按钮切换深浅色，点「调试」可以切到「雪山暮色」、导入本地照片或暂停数据。

「设置 → 主题外观 → 液态玻璃」保留标准、聚焦、融合三种布局。「调试」里也可切换。布局与玻璃范围可分别选择。想让长列表也透出背景，选择「全域玻璃」。如果更需要阅读对比度，使用「分层玻璃」。初代玻璃仍是第五个主题。

* 在设备页长按曲线拖动读数，横划「全部、在线、限速、封锁」快速筛选。「近 7 天」里还有设备范围、优先与分流、随机 MAC。选择后两项之一时，第四格临时显示该选项。
* 点底栏旁的放大镜搜索。批量选择和退出都在设备标题旁。「…」里可以找模板、白名单、维护与清理。
* 按住底栏的当前项，横拖后折返再松手。透镜随手指移动，松手后切页。在应用页可直接横滑顶部的三组统计数字。
* 护航页把连接数与护航状态放在一起。分析页把流量趋势与套餐编辑分开，设置页把四个常用入口放在表单上方。

## 布局与材质

生产界面和离线预览共用 `webroot`。生产环境沿用原本的偏好键 `hnc6.lg_layout`，增加可选值 `fusion`。未设置偏好的用户仍沿用标准布局。非液态玻璃主题保留布局偏好而不启用它。预览重新打开时从构建参数指定的布局开始。可导出的视觉参数描述材质与动效，布局和玻璃范围单独控制。

设备页复用标准布局的实时曲线、采样标注、带宽与风险提示。设备列表、弹层和底栏搜索复用聚焦布局。筛选共用设备谓词和计数，次要操作复用现有入口。切换时按布局名称刷新当前页，隐藏页面在再次访问时更新。设置编辑器和套餐配置保留原来的节点标识，诊断导出表单沿用未提交的输入。

光学引擎按页面选择一个主要概览区域。其内部的分段控件和数字共享该区域的背景采样。分层时长列表、表单保留底色。全域模式下，同一块阅读区共享一个采样面。所有设备行都沿用原生文字与图标。

WebGL 可采样可控的壁纸和场景，合成器的背景滤镜负责滚动内容等实际底层画面。普通网页无法任意取得整个 DOM 的实时像素作为着色器纹理。关闭 WebGL 或在不同 WebView 中运行时，折射效果取决于可用的浏览器滤镜。棋盘和彩条用于看边缘位移与颜色分离，纯透、零浓度下可能影响文字对比。

## 离线构建与验证

审核源码包已附两张内置图片。运行 `node review/build-fusion.cjs --check` 可重建并核对 SHA-256。若自行修改前端，去掉 `--check`。也可以在源码目录自行构建不内置照片的版本。

```sh
node tools/ui_mock/build.js --sealed --layout=fusion --clear --theme=light --scope=controls --variant=prism dist/HNC-Fusion.html
```

以下命令使用带壁纸的审核构建。浏览器测试使用 Playwright 和 Chromium，部分检查依赖 Pillow、NumPy，录制还需要 FFmpeg。交互录屏由 Chromium 按受控时钟逐帧采集，适合观察手势时序，不能据此估算手机实际帧率。

```sh
python tools/ui_mock/check_fusion.py dist/HNC-Fusion.html out/fusion
python tools/ui_mock/check_fusion.py dist/HNC-Fusion.html out/fallback --no-webgl --sizes 320x720
python tools/ui_mock/check_focus_data.py dist/HNC-Fusion.html out/data
python tools/ui_mock/check_focus_utility.py dist/HNC-Fusion.html --layout fusion --shots out/utility
python tools/ui_mock/check_lab.py dist/HNC-Fusion.html out/lab
node tools/ui_mock/check_simulation.js dist/HNC-Fusion.html
python tools/ui_mock/record.py dist/HNC-Fusion.html out/fusion.mp4 --review --fps 30 --dpr 2
python tools/ui_mock/replay_motion.py out/fusion-frames out/HNC-Fusion-Motion.html
python tools/ui_mock/check_motion_replay.py out/HNC-Fusion-Motion.html out/motion
```

预览内置模拟数据，网络管控只改变模拟状态。构建禁用真实桥接和外部连接。此次只审查 WebUI，不变更后端、版本号或发布状态。尚需 Android 真机验证文件管理器打开方式、输入法、系统手势、安全区、长时间滑动和 GPU 合成表现。
