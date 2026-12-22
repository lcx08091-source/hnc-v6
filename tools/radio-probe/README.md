# HNC 蜂窝核对 V6.4

单次本机只读，无需安装 HNC、重启或开启定位。用已解锁的机主账号，保持无通话、不要换卡。在本机 Root 终端执行完整下载文件。仓库里的 probe.sh 是构建模板。

```sh
cd /sdcard/Download
sha256sum -c hnc_radio_v64.sh.sha256
sh hnc_radio_v64.sh
```

校验失败请停止。运行期间只在 /data/adb 下使用本次创建的私有临时目录。正常返回和可捕获的退出信号都会清理。强制杀进程或断电可能留下 hnc-radio-v64. 开头的目录，内含内置助手，无网络恢复记录。无需回切。本工具不能恢复旧版脚本的操作。

- Android 10 和 11 报告默认数据卡的系统首选制式。Android 12 至 17 读取活动数据卡的用户许可。均不判断实际驻留。
- 只有确认高通硬件、厂商和 ARM64 架构时才用临时的独立 NAS 客户端复读基带偏好与锁状态。缺属性或非高通只走 Android 路径。缺读、配置不同、LTE 空列表或 NR 状态未知均不能证明已解锁。主副订阅与逻辑卡槽不固定对应。
- 不请求小区测量，不读取号码、IMEI 或 IMSI。Android 内部短暂使用订阅编号核对卡槽，不显示编号。只输出版本、槽位、分类摘要和固定错误文字。没有上传、无线设置、自动切卡、频段写入或解锁操作。可只反馈脚本标题至结束间的文字，省略终端其他内容。

## 如何读结果

V6.4 是独立脚本的版本，与 HNC 模块版本分开。没有增加查询次数。

- 「两次一致」比较同一路订阅两次读到的制式和完整频段字段，包括所有未显示的位。主、副订阅分别判断。
- 「可比频段全部一致」才表示本次新旧 LTE 读数在硬件支持、且两套定义都覆盖的带号上相同。按 [libqmi 的 NAS 定义](https://github.com/linux-mobile-broadband/libqmi/blob/1cad48593c8335b9b18992f97bf5320b110a112a/src/libqmi-glib/qmi-flags64-nas.h#L180-L222)，旧字段仅采用 B1–14、B17–21 和 B24–43。B66 只核对扩展字段自身前后是否稳定。没有共同带号或两份投影全为空时不报一致。只输出个数，不输出原始内容。
- 两次都只返回成功结果字段时显示「两次仅有成功回执，锁状态未知」。其他无法解析或不稳定的读数也保留未知。以上均不能判断写入优先级、锁定效果或恢复能力。

## 构建与复核

需要 Go 1.27、JDK 17 或 21、ANDROID_HOME 下的 Android 34 和 Build Tools 34.0.0。从仓库根目录执行。

```bash
bash tools/radio-probe/build.sh out/probe
python3 -B tools/radio-probe/test_probe.py out/probe/hnc_radio_v64.sh
```

本机脚本测试使用系统命令替身和合成回复，真实执行解包、摘要校验与清理。另见 [Android KVM](../radio-kvm/README.md) 与 [频点目标核对](../../docs/RADIO-TARGETS.md)。
