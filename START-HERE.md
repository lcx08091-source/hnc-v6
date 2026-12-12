# HNC v6.1.0 修复交接

请先读 handoff/HNC-v6.1.0-27b3f55-修复清单与原代码.md。基线 27b3f55a3a7c3ef20198dfa6b67adfec8e077b4d。源码目录 hnc-v6 中 753 个文件完整保留。请在副本或新分支中修改，保留原始版本用于对照。

首批完成 03、01、02，余项按清单继续。每项提供修改和测试证据。出现与清单不符的现象时以调用链和测试为准。保持原有兼容性，避免无关重构。完成后交回修订源码或可应用补丁、测试日志与填写好的 review.md。未经授权不推送、不发布、不在真实设备注入故障。

## 附件

- locations.csv 是文件和行号索引，共 63 处。
- review.md 包含 24 组验收用例。
- check-ui.cjs 和 baseline.jsonl 是本地前端复现脚本和原始结果。详见清单验证章节。
- SOURCE.sha256 供核验原始文件。可在解压目录运行 sha256sum -c handoff/SOURCE.sha256。
- 如果仅有说明附件，请从 https://github.com/lcx08091-source/hnc-v6/archive/27b3f55a3a7c3ef20198dfa6b67adfec8e077b4d.zip 取得源码，解压后将项目根目录命名为 hnc-v6。
