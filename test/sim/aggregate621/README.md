# 双客户端总限速回归

适用于独立 Linux 测试机。先准备 HNC Dev 分支同版本的 `tools/netns` 和该目录说明中的依赖与离线 Go 缓存。额外依赖 Linux bridge 和支持用户网络空间的 iproute2。以普通用户运行。输出目录必须尚不存在。

```sh
export HNC_NETNS_DIR=/path/to/hnc-dev/tools/netns
./test/sim/aggregate621/run.sh /path/to/hnc-source /path/to/new-report dual auto
python3 -B ./test/sim/aggregate621/aggregate_check.py /path/to/new-report
./test/sim/aggregate621/run.sh /path/to/hnc-source /path/to/second-report dual shell
python3 -B ./test/sim/aggregate621/aggregate_check.py /path/to/second-report
```

入口只在临时副本添加 `aggregate621` 模式，沿用原有 `run.sh`、`enter.sh` 与 `Sandbox` 的隔离和服务检查。所有编译、服务、路由、队列、发包在专用沙盒内执行。四个独立网络空间为 HNC 网关、测试服务器和两台客户端。第一台客户端内的网桥供第二台客户端接入同一热点。双栈邻居、设备名单和规则回执必须与真实进程吻合。

第四项默认 `auto`，保留正常的执行选择。`shell` 只在隔离根目录中临时停用原生路径。开启、撤销时分别从服务回读实际整形路径与上下行目标，保存在 `shaper-enable.json` 和 `shaper-disable.json`。若自动选择回退到兼容路径，结果按实际路径报告。

可将 `dual` 换成 `4` 或 `6`。每个地址族依次测三组，每组各跑上下行，两台设备同时传输。每个端点由两条 TCP 流合计请求 30 Mbps。每次 12 秒，接收端剔除前 2 秒，按其后 10 个区间的总字节数和总时长复算。

| 阶段 | 设备一 | 设备二 | 预期 |
|---|---|---|---|
| default | 20 Mbps | 无设备规则 | 合计 10 Mbps |
| both | 20 Mbps | 在全局生效时新增 20 Mbps | 合计 10 Mbps |
| reset | 20 Mbps | 20 Mbps | 关闭全局后各 20 Mbps |

各目标容差 ±15%。每台设备至少 9 个稳态区间收到数据。核对内核根类、设备类、默认类的计数变化和关闭后的设备上限。没有规定两台设备等分带宽。

`sla_result.json` 保留各轮结果。原始接收端、发送端、队列文本、时间戳、进程摘要和控制回执供离线复算。超过容差将继续收集后续组，最终返回非零。复算命令同样以非零表示验收未通过，样本缺失或不一致时会报告校验错误。
