# hnc_tc_ingress

Android 热点入口的原生 rtnetlink 工具，支持 arm64 与 armeabi-v7a。默认将热点上行重定向到 IFB。仅在系统允许读取及创建对应过滤器时使用。WebUI 由网络控制器选择路径，用户无需手工执行。

## 操作和所有权

- `<iface> <ifb_iface> [prio]` 添加 matchall 重定向，默认优先级 2，优先级 1 留给 HNC 的 clsact 程序。
- `del <iface> [prio]` 只删除本工具标记的重定向。
- `police <iface> <rate> [prio] [all|ip|ipv6|dual] [src_ip]` 添加限速。速率可用整数 kbit 或 mbit，范围 64 kbit/s 到 10 Gbit/s。无单位沿用字节每秒。dual 使用相邻两个优先级，不能同时指定单个来源地址。
- `police-del <iface> <prio> [all|ip|ipv6|dual]` 只删除本工具标记的 police 动作。此 CLI 不接管脚本或 Go 安装的规则。

控制器创建 clsact 时可复用已有队列。过滤器采用排他创建及 action cookie，核对网卡、链、协议、优先级、动作和目标。重复的相同目标幂等。外部过滤器、旧版无标记规则和其他目标都保留，返回冲突。删除前读取具体 handle，删除后再读一次。双栈第二步失败时仅补偿本次新建的 IPv4 规则。u32 的空哈希表可能由内核保留，工具不会为了删除表头而清空整层优先级。

成功只表示读回了匹配的过滤器。是否有真实流量仍需另查计数器。内核拒绝 dump、返回中断或不回显 cookie 时会返回失败，调用方应重新读取线路状态。旧内核若在添加时忽略 cookie，未确认归属的规则须保留并人工核查。不要盲删优先级。

| 退出码 | 含义 |
| --- | --- |
| 0 | 验证成功或待移除的规则已不存在 |
| 1 | 热点接口不存在 |
| 2 | IFB 不存在 |
| 3 | 冲突、命令失败或未能核验 |
| 4 | 参数错误 |

## 构建和回归

在本目录执行 `bash ./build.sh arm64` 或 `bash ./build.sh arm`，依赖 ANDROID_NDK。构建脚本同时更新仓库中的打包路径，建议在隔离的构建目录使用。

在仓库根的隔离 Linux 来宾内执行 `bash ./test/sim/run_ingress_ownership.sh`。脚本使用独立网络命名空间，缺少工具时返回 77。需要 iproute2、unshare、C 编译器及创建虚拟网络的权限，内核需支持 clsact、IFB、dummy、u32、matchall、mirred、police 与 gact。也可将同源宿主编译的 Linux 二进制路径作为第一个参数。此测试不在手机运行。

## License

GPL-2.0. The nlattr helpers (`addattr_l`, `addattr_nest`,
`addattr_nest_end`) are patterned after iproute2's `lib/libnetlink.c`, which
is itself GPL-2.0.
