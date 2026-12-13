# HNC Launcher (C)

`hnc_launcher` 和 `fork_probe` 是 HNC v5.3.0 引入的 C 程序,替代之前的 Go `hnc_dpid_supervisor`。

## 为什么用 C

ColorOS 16 + SukiSU 内核组合上,Go runtime 的 `fork+execv` 路径(`CLONE_VM|CLONE_VFORK`)会被某条内核策略拦下报 EPERM。但同环境下标准 C `fork() + execv()` **100% 工作**。

测试矩阵(2026-05 Realme RMX5010):

| 启动器 | ColorOS 16 + SukiSU | 普通 Android 11+ |
|---|---|---|
| Go `hnc_dpid_supervisor` | FAIL (EPERM) | OK |
| Shell `hnc_dpid_guard.sh` | OK | OK |
| **C `hnc_launcher`** | **OK** | OK |

C launcher 在所有环境都能工作,所以现在是首选。v5.33 起 shell guard 与 Go supervisor
都已删除: C launcher 不能用时走 direct(Go 看门狗直接盯 `hnc_dpid`,见
`src/dpid/cmd/hnc_watchdog/m5.go`)。

## 两个程序的关系

```
service.sh 启动序:
    1. fork_probe /system/bin/true   <- 探测 C fork+execv 行不行
       └─ exit 0 -> 走 C launcher
       └─ exit !=0 -> direct(看门狗直接盯 hnc_dpid)

    2. exec hnc_launcher               <- 长期运行, 守护 hnc_dpid
       └─ fork hnc_dpid
       └─ dpid 死了 -> 退避重启
       └─ 60s 内连续退出 5 次 -> 冷却 120s，复核保护记录后重新监督
```

`fork_probe` 是一次性诊断工具,跑完就退。`hnc_launcher` 是长期 daemon。

## 文件清单

- **`fork_probe.c`** (~150 行) — 探针。fork + execv + waitpid,完整报告每一步成功/失败
- **`hnc_launcher.c`** — daemon。fork dpid + 信号处理 + crash loop 冷却自愈 + 单实例锁
- **`build.sh`** — NDK / host 编译脚本(自动从 `../../module.prop` 注入 `-DHNC_VERSION`)

## 编译

```bash
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/26.1.10909125
sh ./build.sh           # 编到当前目录
sh ./build.sh install   # 编完拷贝到 ../../bin/
```

需要 NDK r23+(任何含 API 24 sysroot 的版本都行)。

## hnc_launcher 关键行为

### 启动

```sh
nohup /data/local/hnc/bin/hnc_launcher >> /data/local/hnc/logs/dpid_launcher.log 2>&1 &
```

启动后:
1. 检查 `dpid_guard.pid`,如果有别的 launcher 在跑则直接退
2. 检查 `run/dpid.crashflag` 最近 60 秒内的保护记录。启动器看到 5 条时先冷却 120 秒。单条启动预记不会触发冷却。
3. 核实 `dpid.lock` 后启动 `hnc_dpid`，写 PID 并进入监督循环。

### 崩溃保护与恢复

- 启动器在 60 秒内遇到 5 次意外退出或连续 5 次 fork 失败时会进入 120 秒冷却。意外退出包括未经停止请求的退出码 0。
- DPID 启动时独立检查 60 秒内的 3 条保护记录。两个进程都识别 Unix 秒，允许最多 5 秒的时钟偏差。DPID 在尝试采集前写入预记，健康运行 5 分钟或正常停采时撤回自己的预记。保护记录条数不能直接当成真实崩溃次数。
- 冷却结束后只清理不含近期保护记录的有效旧文件。遇到冲突、格式损坏、锁忙或无法核验的文件会保留原件，并记录原因。
- 旧实例持有 `dpid.lock` 时，启动器核验可执行文件、进程启动时间及对应的内核写锁。PID 被复用或证据不足时等待锁释放。支持 pidfd 的内核使用稳定进程句柄，旧内核在重新核对身份后才发送信号。

### 信号

- SIGTERM/SIGINT/SIGHUP -> 优雅退出。如果 dpid 子进程还在,向它 SIGTERM 然后 waitpid
- SIGCHLD -> 不在 handler 里 reap,留给主循环的 `waitpid()` 阻塞返回
- SIGPIPE -> 忽略(写日志文件磁盘满时不至于挂)

### 退出码

| code | 含义 |
|---|---|
| 0 | 启动器收到正常停止请求或完成帮助与版本查询 |
| 1 | 单实例检测失败或致命初始化错误 |
| 2 | 命令行参数错 |

## fork_probe 用法

```bash
fork_probe /system/bin/true
fork_probe /system/bin/id
```

输出形如:

```
=== fork_probe v1 ===
self pid=12345
target=/system/bin/true
[1/3] calling fork()...
  fork OK, child pid=12346
[2/3] calling execv(/system/bin/true)...
  fork OK, in child (pid=12346, ppid=12345)
[3/3] waiting for child...
  child exited 0  SUCCESS!
=== RESULT: C fork+execv WORKS on this device ===
```

`./service.sh` 只看 exit code,不看 stdout。

## 调试

```bash
# 看 launcher 日志
tail -f /data/local/hnc/logs/dpid_launcher.log

# 检查启动保护记录，当前采集会话可能包含一行预记
cat /data/local/hnc/run/dpid.crashflag
```

## 编译要求

- Android NDK r23+(用到的 API 都很基础,任何版本都行)
- API level 24+(Android 7.0+)
- 动态 PIE 链接(`-fPIE -pie`,**不是** `-static`)

**rc30.12.34 文档修正**:本文件之前写 "静态链接(`-static`)",这是
v5.2 时期的实情。rc30.12.28 三修之后改用普通 PIE 动态链接 — 因为
NDK 的 Bionic libc 静态链接时会出现 TLS segment underaligned 问题,导致
launcher 在某些 KSU 版本上启动失败。`./build.sh` 自己的注释已经写清楚这段
历史,但本 README 没跟。本版同步。

动态链接的可靠性来源:`/system/lib64/` 在 post-fs-data 阶段早已 mount,
这是 Android 启动流程的硬保证,launcher 启动时不会找不到 libc。
之前 README 担心的 "/system/lib64 未 mount 完" 是不存在的问题。

`fork_probe` 一直是动态链接,这个没变。

## 版本

`hnc_launcher`: `0.1.0-<HNC_VERSION>` (由 `./build.sh` 从 `module.prop` 自动注入 `-DHNC_VERSION`,支持 `--version`)
`fork_probe`: 0.1.0 (稳定不动)

`0.1.0-` 引擎前缀稳定保留,后缀随 HNC 模块版本同步对齐。

## License

同 HNC 主项目(待 Ling 选型,见仓库根 `LICENSE.TODO`)。
