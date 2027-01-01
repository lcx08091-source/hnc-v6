# 模块成品核验与复建

在 Linux x86_64 构建机的仓库根目录执行。构建步骤以 `./.github/workflows/build.yml` 为准。两个架构分别保存原始 ZIP、同名 SHA256 和 `.zip.build.json`。最后一个文件只随 Actions 工件归档，刷入时只选内层对应架构的模块 ZIP。

## 构建记录

- Go 固定为 1.27.5，禁用自动切换工具链。记录三份 Go 程序自身的目标架构、CGO、裁剪路径等设置，以及版本注入参数。ARMv7 使用 GOARM=7。
- NDK 固定为 30.0.16248370，原生编译目标为 API 28。BPF 也使用该 NDK 的 clang 和 llvm-strip。BPF 只剥离调试信息，保留 tc 和 BTF。剥离失败中止构建。
- DEX 使用 JDK 17、Build Tools 34.0.0 和 android-34。编译前核实 D8 和平台 JAR 的 SHA256。更换 SDK 修订版时，先审查差异再更新摘要，不按机器已安装的最高版本选择。
- 每份记录包括提交、构建脚本摘要、最终 ZIP 摘要、按解压内容计算的逐项摘要和 ELF 各节的长度、摘要与执行标志。原生 ELF 检查符号表和调试节。Go 纯编译产物使用链接器的 `-s -w`，经 NDK 链接的产物由 llvm-strip 处理。

单独复跑时需要与工作流相同的构建目录，设置 `ANDROID_HOME`、`ANDROID_NDK` 和 `RUNNER_TEMP`。在构建 BPF **之前**导出 `HNC_BPF_ARGS="$RUNNER_TEMP/hnc-bpf.args"`，保留实际编译参数。DEX 命令为 `python3 -B ./tools/release_artifact.py dex ./bin/hnc_applabel.dex`。

完成压缩、ARMv7 覆盖、订阅改写及运行清单生成后，在原构建目录核对成品。以下变量分别指向两个 ZIP。记录命令要求构建目录和包内文件匹配，不能用当前构建机参数为历史包补录来源。

```sh
HNC_EXPECT_ABI=arm64-v8a sh ./bin/artifact_sanity_check.sh "$OUT_ZIP"
HNC_EXPECT_ABI=armeabi-v7a sh ./bin/artifact_sanity_check.sh "$OUT_ZIP_ARMV7"
python3 -B ./tools/release_artifact.py record arm64-v8a "$OUT_ZIP"
python3 -B ./tools/release_artifact.py record armeabi-v7a "$OUT_ZIP_ARMV7"
```

## 同一提交的两次构建

分别比较 arm64 和 armv7 的 ZIP，无需连接网络、下载工具链或写入原件。比对不受 ZIP 压缩方式、时间戳或文件排列顺序影响。

```sh
python3 -B ./tools/release_artifact.py compare "$FIRST_ARM64" "$SECOND_ARM64"
python3 -B ./tools/release_artifact.py compare "$FIRST_ARMV7" "$SECOND_ARMV7"
```

出现差异时按文件检查两次的构建记录。标为 `EXEC` 的节包括原生代码和 BPF 的 `tc`，需单独核查生成指令和行为。相同长度不代表相同代码。DEX、数据节、布局以及文件增删也会令对比失败。

仅限已查明原因的 GNU 或 Go 构建标识负载差异，可在比较命令末尾附加 `--build-id-reason "$REVIEW_REASON"` 并保存输出。工具逐字节核实其余内容，对比两份运行清单前各自校验清单与包内文件对应关系。没有原因说明、节头或填充变化、可执行节变化都不能通过此选项放行。旧包缺少运行清单时仍可彼此比较。
