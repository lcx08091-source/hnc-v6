#!/system/bin/sh
# v5.3.0-rc5 artifact picker regression tests
#
# rc30.12.34 (TASK-B2): fixture 跟当前 artifact_sanity_check.sh 必需文件集对齐.
# baseline rc30.12.30 的 sanity gate 加了 hnc_dpid / dpi_rules.json 等必需
# 必需文件, fixture 没跟, 导致这两个 unit test 红灯. 不改业务功能, 只把测试夹具
# 补全跟得上当前 sanity gate.

_ARC5_STANDALONE=0
if ! command -v test_start >/dev/null 2>&1; then
    _ARC5_STANDALONE=1
    HNC_REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
    export HNC_REPO_ROOT
    . "$HNC_REPO_ROOT/test/lib.sh"
fi

. "$HNC_REPO_ROOT/test/helpers/artifact_manifest.sh"
. "$HNC_REPO_ROOT/test/fixtures/runtime_manifest.sh"

_rc5_detect_httpd_ver() {
    local bin="$1" cur_ver="$2" v=""
    if [ -n "$cur_ver" ] && grep -a -F "$cur_ver" "$bin" >/dev/null 2>&1; then
        printf '%s' "$cur_ver"
        return 0
    fi
    if command -v strings >/dev/null 2>&1; then
        v=$({ strings -a "$bin" 2>/dev/null || strings "$bin" 2>/dev/null; } \
            | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.?[0-9]+(\.[0-9]+){0,3})?(-(hotfix|hf)[0-9]+(\.[0-9]+)?)?$' \
            | grep -v '^v[01]\.' | tail -1)
    fi
    printf '%s' "$v"
}

make_minimal_module_zip_rc5() {
    out="$1"
    d="$HNC_TEST_DIR/min_module_rc5"
    rm -rf "$d"
    mkdir -p "$d/daemon/hnc_httpd" "$d/webroot" "$d/bin" "$d/data"
    cp "$HNC_REPO_ROOT/module.prop" "$d/module.prop"
    cp "$HNC_REPO_ROOT/daemon/hnc_httpd/hnc_httpd" "$d/daemon/hnc_httpd/hnc_httpd"
    [ -f "$HNC_REPO_ROOT/LICENSE" ] && cp "$HNC_REPO_ROOT/LICENSE" "$d/LICENSE"
    # In source-patch tests the checked-in binary may still be the previous rc;
    # align module.prop to the embedded binary version so artifact_sanity_check
    # can validate the mechanism without requiring Go compilation in the test VM.
    cur_ver=$(awk -F= '$1=="version"{print $2; exit}' "$d/module.prop" 2>/dev/null | tr -d '\r')
    embedded_ver=$(_rc5_detect_httpd_ver "$d/daemon/hnc_httpd/hnc_httpd" "$cur_ver")
    if [ -n "$embedded_ver" ] && [ "$embedded_ver" != "$cur_ver" ]; then
        sed -i "s/^version=.*/version=$embedded_ver/" "$d/module.prop"
    fi
    # 检测 hnc_httpd 的 ELF 架构, 缺省 native 二进制占位与 pkg_abi 与之保持一致
    _httpd_m=""
    if command -v od >/dev/null 2>&1; then
        _httpd_m=$(od -An -tx1 -j18 -N2 "$d/daemon/hnc_httpd/hnc_httpd" 2>/dev/null | awk '{print $1 " " $2}')
    fi
    if [ "$_httpd_m" = "28 00" ]; then
        echo "armeabi-v7a" > "$d/bin/hnc_pkg_abi"
        sed -i '/^updateJson=/d' "$d/module.prop"
    else
        echo "arm64-v8a" > "$d/bin/hnc_pkg_abi"
    fi
    # rc30.12.34 (TASK-B2): 把当前 sanity 必需的全部文件都拷过来.
    # 如果 baseline 仓库里缺某个文件 (例如 CI 现编的二进制还没产出), 单测会用
    # 这里的 fallback 生成占位(ELF 占位匹配期望 ABI + 名称标记).
    for relpath in $_REQUIRED_FILES_v5_3_rc5; do
        src="$HNC_REPO_ROOT/$relpath"
        dst="$d/$relpath"
        mkdir -p "$(dirname "$dst")" 2>/dev/null
        [ -f "$dst" ] && continue
        if [ -f "$src" ]; then
            cp "$src" "$dst"
        else
            case "$relpath" in
                bin/hnc_dpid|bin/hnc_clsact_ctl|bin/hnc_tc_ingress|bin/hnc_watchdog|bin/hnc_launcher|bin/fork_probe|bin/hotspotd|bin/hnc_ipc|bin/mdns_resolve)
                    if [ "$_httpd_m" = "28 00" ]; then
                        { printf '\177ELF\001\001\001'; dd if=/dev/zero bs=1 count=11 2>/dev/null; printf '\050\000'; printf '\nhnc_dpid 0.5.4 %s\n' "${embedded_ver:-$cur_ver}"; } > "$dst"
                    else
                        { printf '\177ELF\002\001\001'; dd if=/dev/zero bs=1 count=11 2>/dev/null; printf '\267\000'; printf '\nhnc_dpid 0.5.4 %s\n' "${embedded_ver:-$cur_ver}"; } > "$dst"
                    fi
                    chmod 755 "$dst"
                    ;;
                bin/hnc_clsact.o)
                    printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\001\000\367\000' > "$dst"
                    ;;
                bin/hnc_applabel.dex)
                    printf 'dex\n035\0Lio/hnc/applabel/AppLabel;\0Lio/hnc/applabel/UsbTether;\0Lio/hnc/applabel/RadioSurvey;\0Lio/hnc/applabel/RadioPolicy;\0Lio/hnc/applabel/RadioCards;\0Lio/hnc/applabel/RadioRanges;\0' > "$dst"
                    chmod 644 "$dst"
                    ;;
                *)
                    echo "# placeholder for $relpath (test fixture)" > "$dst"
                    ;;
            esac
        fi
    done
    fixture_runtime_manifest "$d" && (cd "$d" && zip -q -r "$out" .)
}

_rc5_check_prereq() {
    if ! _REQUIRED_FILES_v5_3_rc5=$(artifact_fixture_manifest "$HNC_REPO_ROOT"); then
        test_fail "unreadable or outdated WebUI asset manifest"
        return 1
    fi
    if ! command -v zip >/dev/null 2>&1 || ! command -v unzip >/dev/null 2>&1; then
        test_skip "zip/unzip unavailable"
        return 1
    fi
    if [ ! -f "$HNC_REPO_ROOT/daemon/hnc_httpd/hnc_httpd" ]; then
        test_skip "hnc_httpd binary unavailable in source tree"
        return 1
    fi
    _pver=$(awk -F= '$1=="version"{print $2; exit}' "$HNC_REPO_ROOT/module.prop" 2>/dev/null | tr -d '\r')
    _ever=$(_rc5_detect_httpd_ver "$HNC_REPO_ROOT/daemon/hnc_httpd/hnc_httpd" "$_pver")
    if [ -z "$_ever" ]; then
        test_skip "hnc_httpd binary is unversioned dev build"
        return 1
    fi
    return 0
}

_rc5_test_direct() {
    test_start "v5.3 rc5 artifact_pick_flashable accepts a direct module ZIP"
    _rc5_check_prereq || return 0
    direct="$HNC_TEST_DIR/HNC-v5_3_0-rc5-arm64.zip"
    outdir="$HNC_TEST_DIR/picked_direct"
    make_minimal_module_zip_rc5 "$direct"
    out=$(sh "$HNC_REPO_ROOT/bin/artifact_pick_flashable.sh" "$direct" "$outdir" 2>&1); rc=$?
    assert_eq "0" "$rc" "direct module zip should pass artifact picker" || return 0
    assert_contains "$out" 'source ZIP already has module.prop at root' "picker should detect direct flashable zip" || return 0
    assert_contains "$out" 'flashable_artifact=' "picker should print flashable_artifact path" || return 0
    test_pass
}

_rc5_test_outer() {
    test_start "v5.3 rc5 artifact_pick_flashable extracts Actions outer wrapper ZIP"
    _rc5_check_prereq || return 0
    inner="$HNC_TEST_DIR/HNC-v5_3_0-rc5-arm64.zip"
    outer="$HNC_TEST_DIR/actions-download-rc5.zip"
    outdir="$HNC_TEST_DIR/picked_outer"
    make_minimal_module_zip_rc5 "$inner"
    # 构建记录只随 Actions 外层工件保存，不影响刷机包选择。
    printf '{}\n' > "$inner.build.json"
    (cd "$HNC_TEST_DIR" && zip -q "$outer" "$(basename "$inner")" "$(basename "$inner").build.json")
    out=$(sh "$HNC_REPO_ROOT/bin/artifact_pick_flashable.sh" "$outer" "$outdir" 2>&1); rc=$?
    assert_eq "0" "$rc" "outer wrapper should be accepted after extracting inner module zip" || return 0
    assert_contains "$out" 'outer wrapper' "picker should identify Actions outer wrapper" || return 0
    assert_contains "$out" 'inner flashable ZIP extracted' "picker should extract inner flashable zip" || return 0
    assert_contains "$out" "flashable_artifact=$outdir/$(basename "$inner")" "picker should print extracted inner path" || return 0
    test_pass
}

_rc5_test_direct
_rc5_test_outer

if [ "$_ARC5_STANDALONE" = 1 ]; then
    print_test_summary
    exit $?
fi
