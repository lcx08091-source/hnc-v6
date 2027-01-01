#!/system/bin/sh
# 从两个不同长度的目录编译真实对象，检查 BTF 源文件位置。只编译，不加载到内核。
test_start "clsact BPF 从不同源码路径编译时内容相同，保留相对源位置"

_clsact_build_pair() (
    for path in a "second checkout"; do
        root="$HNC_TEST_DIR/$path"
        mkdir -p "$root/daemon/clsact_ctl" "$root/src/dpid/bpf" || exit 1
        cp "$HNC_REPO_ROOT/module.prop" "$root/" || exit 1
        cp "$HNC_REPO_ROOT/daemon/clsact_ctl/build.sh" "$HNC_REPO_ROOT/daemon/clsact_ctl/main.c" "$root/daemon/clsact_ctl/" || exit 1
        cp "$HNC_REPO_ROOT/src/dpid/bpf/"* "$root/src/dpid/bpf/" || exit 1
        (cd "$root" && CC=cc HNC_SKIP_BPF_BUILD=0 HNC_HOST_OUT="$root/ctl" bash ./daemon/clsact_ctl/build.sh host) || exit 1
        obj="$root/bin/hnc_clsact.o"
        test -s "$obj" && LC_ALL=C grep -aFq 'src/dpid/bpf/hnc_clsact.bpf.c' "$obj" || exit 1
        if LC_ALL=C grep -aFq "$HNC_TEST_DIR/" "$obj"; then
            echo "对象包含构建机目录"
            exit 1
        fi
    done
    cmp "$HNC_TEST_DIR/a/bin/hnc_clsact.o" "$HNC_TEST_DIR/second checkout/bin/hnc_clsact.o" || exit 1
    # 注入剥离失败，禁止把带有调试段的新文件当作成品。
    if (cd "$root" && CC=cc BPF_STRIP=false HNC_SKIP_BPF_BUILD=0 HNC_HOST_OUT="$root/ctl" bash ./daemon/clsact_ctl/build.sh host); then
        echo "剥离失败却返回成功"
        exit 1
    fi
    cmp "$HNC_TEST_DIR/a/bin/hnc_clsact.o" "$root/bin/hnc_clsact.o"
)

if ! command -v cc >/dev/null 2>&1 || ! command -v bash >/dev/null 2>&1 ||
   [ ! -f /usr/include/linux/bpf.h ] || ! "${BPFCC:-clang}" --print-targets 2>/dev/null | grep -q bpfel; then
    test_skip "需要主机 Bash、cc、Linux BPF 头文件和带 bpfel 目标的 Clang"
elif _clsact_build_log=$(_clsact_build_pair 2>&1); then
    test_pass
else
    test_fail "$_clsact_build_log"
fi
