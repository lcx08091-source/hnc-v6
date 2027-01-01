# 在隔离的 Linux 网络中验收 HNC

用普通用户从可信源码目录执行。每次运行指定一个尚不存在的输出目录。脚本不下载依赖，不连接公网。若系统禁用无特权用户命名空间或内核缺少所需队列，脚本会停止。不得在宿主网络直接执行内部脚本。

## 运行

已在 Debian 13 x86_64 上验证。需要内核允许用户、挂载、进程和网络命名空间，支持 veth、IFB、HTB、mirred、netfilter 和 AF_PACKET。需要 Bash、util-linux、Bubblewrap、iproute2、iptables、ethtool、iputils-ping、iperf3、curl、OpenSSL 3、GCC、Go 1.27 和 Python 3.11 以上。两个 Go 模块的依赖应已在模块缓存中。

页面检查额外需要 Node、Playwright、对应的 Chromium headless shell 及中文字体。指定实际安装目录。若通过本地解包提供 iperf3 等依赖，可将 HNC_LAB_USR 指向包含 bin、lib 和 share 的专用 usr 目录。请勿指向个人主目录。

```bash
export NODE_PATH="$PWD/node_modules"
export PLAYWRIGHT_BROWSERS_PATH="$HOME/.cache/ms-playwright"
./tools/netns/run.sh /tmp/hnc-quick smoke
./tools/netns/run.sh /tmp/hnc-two-ports multiport
./tools/netns/run.sh /tmp/hnc-stacked stacked
python3 tools/netns/verify.py /tmp/hnc-stacked stacked
./tools/netns/run.sh /tmp/hnc-accept full
python3 tools/netns/verify.py /tmp/hnc-accept
```

脚本最后一个参数也可以指定单组。单组只出该组结果。full 包含控制面、测速、界面、稳态和恢复。layout、drain、renew、multiport 分别单独运行。只有 renew 把实验进程的 HNC_V6_GRACE 从默认 300 秒缩短到 12 秒。

只需比较两个版本在相同页面操作下的开销时，可以各运行一次 `steady`，每次使用新目录。例如 `./tools/netns/run.sh /tmp/hnc-compare-a steady`，再用 `python3 tools/netns/verify.py /tmp/hnc-compare-a steady` 离线复算。先确认两版都完成 12 次传输、相同的 15 次切页和 540 次独立轮询，再分别比较浏览器 API 响应次数、计时器延误和各进程逐分钟 RSS。浏览器请求与独立轮询分开统计。

| 组 | 内容 |
|---|---|
| multiport | 热点启动后新接入第二个独立下游。验证两个接口的设备归属、统计规则建立时机、次口限速回执和实收、按地址族分别入账及清除回执。入口直接断言并保留原始接收报告，独立于 full。 |
| smoke | 真实内核能力、设备发现、20 Mbit/s 双向下发、HTTPS 采集和一次 12 秒 TCP 下行 |
| control | 兼容、精确、兼容三次同速应用，复位，重复设限的双向计数，按管理 API 导入和删除本地 HTTPS 域名规则。再切换本次沙盒的采集配置，核对重绑 202 和 200、暂停期间的正常 HTTPS 以及恢复后两次采样 |
| rates | IPv4、IPv6 各 1、20、100 Mbit/s，每档双向 TCP 与 UDP，共 24 组。对照直通、轻载、20 Mbit/s TCP 满载和恢复 |
| layout | 跨版本布局对照专用。五个主页面、三种视口及暗色轻量模式。记录生成布局框的元素及伪元素中使用背景滤镜的元素数及其嵌套数，不等于实际 GPU 图层数 |
| ui | 一次性配对，在真实下载中核对设备计数、API、首页和详情页，限速核验，中文备注往返，五个主页面及 DPI 页，窄屏、横屏、桌面、暗色与轻量显示。RC2 还在设置页重测设备能力，对照自动与手动两轮的接口索引、能力和队列记录，并检查 320 与 390 像素宽度下的按钮和内容 |
| stacked | 单客户端附加组。仅开 10 Mbps 总控、再加单台 20 Mbps、只限下行、只限上行、撤销总控、重新开启。每次双向各测 12 秒，并保存每一方向的内核队列与 TCP 接收端数据 |
| steady | 180 秒，每 15 秒开始一次 12 秒传输，交替 TCP 和 UDP。每秒轮询三个 API，另有真实 HTTPS 和浏览器切页 |
| renew | 附加 IPv6 地址正常分配、撤回、到期回收和宽限内回归。只对本组使用 12 秒宽限，读真实开机时间与内核事件。原地址继续用于双栈连通性检查 |
| drain | 撤限后观察到本次 HTTP 服务启动的 ./bin/v6_sync.sh 真实持锁时，向该服务发出 TERM。要求子进程已回收、两把锁自然释放，双栈仍互通。若未观测到持锁窗口则报错 |
| recovery | 用 pidfd 仅终止已验证为本次启动器子进程的 DPI 进程，观察自动恢复。撤销规则，按顺序停服并连续执行两次清理 |

跨版本对照时，在 RC4 的干净归档中复制新版 tools/netns 目录，在两版各运行一次 layout。两个版本使用相同的 Chrome 和视口，先切到液态玻璃全量效果，再按同一顺序进入各页。该组仅用于核对布局，不能代替新版的完整交互与数据测试。

## 隔离与口径

1. 外层拒绝 root。先以 unshare 创建独立用户、PID、网络和挂载空间。内层再次确认与外层 PID 和网络标识不同，只有 lo，且不存在默认路由。只读 sysfs 重新挂载到当前网络空间。Bubblewrap 只暴露所需的只读路径与新报告目录，运行目录在临时文件系统中。不会使用宿主 veth、路由、SSH 接口或防火墙。
2. 两个额外的私有网络空间分别运行客户端与上游。路由器仅连接这两端。IPv4 使用 192.168.43.0/24 和 198.51.100.0/24，IPv6 使用 2001:db8:1::/64 和 2001:db8:2::/64。仅为对端测试网段加路由。为使队列按包计费，关闭实验 veth 的 GRO、GSO 和 TSO。
3. 由实验入口完成打开热点的准备，再交给原有探测、队列、防火墙和五个进程。看门狗独立发现客户端，API 通过本机管理凭据下发策略，浏览器走一次性配对。只归档响应摘要，不写入 PIN、管理凭据、会话或 TLS 私钥。Linux 运行的是同源主机二进制，hotspotd 使用无硬件卸载适配器。Android 安装、真机 Wi-Fi、硬件快路径及蜂窝网络另验。
4. 每次测速 12 秒。两方向均由发送端主动连向 iperf3 服务端。忽略开始两秒和尾部不足整秒的附加区间。用接收端第 3 至 12 个区间的总字节乘 8，除以这些区间总秒数和一百万。TCP 使用四流，100 Mbit/s 使用同设备百流。UDP 发送负载为目标的 105%，每个数据报载荷 1200 字节。超出整形带宽的 UDP 丢弃另记，和轻载 ping 丢包分开。稳态误差上限 15%，超标时仅复测一次并保存两个结果。
5. P95 取升序第 ceil(0.95 × 样本数) 项。轻载增量上限 5 毫秒，每百包额外丢包不超过 1 个。满载 P95 上限 250 毫秒且每百包最多丢 2 个。停流后立即取 40 个约两秒的样本，要求无丢包且 P95 回到基线加 5 毫秒内。
6. 每三秒读取五个进程的 RSS 和文件描述符数，按分钟取中位数。最后一分钟相对第二分钟，单进程增量超过 8 MiB 或 4 个描述符需要复核。接口 P95 不超过 250 毫秒，单次小于两秒。浏览器另计每 100 毫秒一次的前台计时器超时量，P95 不超过 50 毫秒、最长不超过一秒。该口径只反映短测窗口，无法排除慢泄漏，也不等于真机帧率。

## 证据

sla_result.json 保存运行环境、实测和完成标志。分组 JSON 包含接收端区间和各流的本地、远端实验地址，复算时逐条核对地址族和方向。.ping 保存逐包时间，steady-samples.json 保存资源与接口样本。stop.json 记录各写者停服及清理前后的锁状态，独立 drain 组的 drain.json 记录持锁停服结果。verify.py 按原始记录独立复算。输出目录还包含实验地址、程序日志与截图，对外分享前应检查内容。WebUI 摘要按文件相对路径的字典序逐个追加路径、空字节和文件 SHA-256 二进制摘要后再取 SHA-256，可和压缩后的安装包内容比对。
