#!/system/bin/sh
# 在测试目录内模拟当前模块和等待重启的安装包，使用真实的切换、安装入口。
: "${HNC_TEST_DIR:?请通过 test/run_all.sh 运行}"
. "$HNC_REPO_ROOT/test/fixtures/runtime_manifest.sh"
export HNC_TEST_MODE=1 HNC_MODULES_DIR="$HNC_TEST_DIR/modules"
live="$HNC_MODULES_DIR/hotspot_net_ctl"
stage="$HNC_TEST_DIR/modules_update/hotspot_net_ctl"
prop="$live/module.prop"
stable=https://raw.githubusercontent.com/lcx08091-source/hnc-v6/main/update.json
dev=https://raw.githubusercontent.com/lcx08091-source/hnc-v6/dev/update-dev.json

channel_prop() {
    printf 'id=%s\nname=HNC\ndescription=保留 %s\nupdateJson=%s\nversionCode=123\n' "${2:-hotspot_net_ctl}" "$stable" "$1"
}
channel_fixture() {
    mkdir -p "$1/bin" &&
        cp "$HNC_REPO_ROOT/bin/hnc_arch.sh" "$HNC_REPO_ROOT/bin/hnc_update_channel.sh" "$1/bin/" &&
        echo arm64-v8a > "$1/bin/hnc_pkg_abi" &&
        channel_prop "$stable" > "$1/module.prop" && chmod 640 "$1/module.prop"
}
channel_cmd() { sh "$live/bin/hnc_update_channel.sh" "$1" > "$HNC_TEST_DIR/result"; }
channel_ok() {
    channel_cmd "$1" && grep -q '"ok":true' "$HNC_TEST_DIR/result" &&
        grep -q '"available":true' "$HNC_TEST_DIR/result" &&
        grep -q "\"channel\":\"$2\"" "$HNC_TEST_DIR/result" &&
        channel_prop "$3" | cmp -s - "$prop" && [ "$(stat -c %a "$prop")" = 640 ]
}
channel_denied() {
    cp "$prop" "$HNC_TEST_DIR/before" && ! channel_cmd dev &&
        grep -q '"ok":false' "$HNC_TEST_DIR/result" && grep -q '"available":false' "$HNC_TEST_DIR/result" &&
        grep -q '"error":"[^"]' "$HNC_TEST_DIR/result" &&
        cmp -s "$HNC_TEST_DIR/before" "$prop"
}

test_start "更新通道切换和重复设置只改 updateJson 并保留文件权限"
if channel_fixture "$live" && channel_ok status stable "$stable" &&
    channel_ok dev dev "$dev" && channel_ok status dev "$dev" &&
    channel_ok dev dev "$dev" && channel_ok stable stable "$stable"; then
    test_pass
else
    test_fail "通道、文件内容或权限不符"
fi

for reason in disable remove update staged url id missing_url missing_id duplicate_id duplicate_url symlink linked_dir armv7; do
    test_start "拒绝切换更新通道并保留原文件 ($reason)"
    channel_fixture "$live" || { test_fail "准备模块失败"; continue; }
    case "$reason" in
        disable|remove|update) touch "$live/$reason" ;;
        staged) channel_fixture "$stage" ;;
        url) channel_prop "$dev.extra" > "$prop" ;;
        id) channel_prop "$stable" other > "$prop" ;;
        missing_url) channel_prop "$stable" | sed '/^updateJson=/d' > "$prop" ;;
        missing_id) channel_prop "$stable" | sed '/^id=/d' > "$prop" ;;
        duplicate_id) echo id=hotspot_net_ctl >> "$prop" ;;
        duplicate_url) echo "updateJson=$stable" >> "$prop" ;;
        symlink) mv "$prop" "$live/target" && ln -s target "$prop" ;;
        linked_dir) mv "$live" "$live.original" && ln -s "$live.original" "$live" ;;
        armv7)
            # 构建流程会从 32 位包中删除只适用于 arm64 的更新地址。
            channel_prop "$stable" | sed '/^updateJson=/d' > "$prop"
            echo armeabi-v7a > "$live/bin/hnc_pkg_abi"
            channel_cmd status && grep -q '"ok":true' "$HNC_TEST_DIR/result" &&
                grep -q '"available":false' "$HNC_TEST_DIR/result" ||
                { test_fail "armv7 应能查看不可用状态"; continue; } ;;
    esac
    if channel_denied && { [ "$reason" != symlink ] || [ -L "$prop" ]; }; then
        test_pass
    else
        test_fail "应拒绝写入且原文件不变 ($reason)"
    fi
done

test_start "更新地址替换失败时不误报成功、不更改原文件、不残留临时文件"
if channel_fixture "$live" && mkdir "$HNC_TEST_DIR/mock" &&
    printf '#!%s\ntouch "$HNC_MODULES_DIR/mv-called"\nexit 1\n' "$HNC_TEST_SH" > "$HNC_TEST_DIR/mock/mv" &&
    chmod 755 "$HNC_TEST_DIR/mock/mv" && PATH="$HNC_TEST_DIR/mock:$PATH" channel_denied &&
    [ -f "$HNC_MODULES_DIR/mv-called" ] && grep -q '"channel":"stable"' "$HNC_TEST_DIR/result" &&
    [ "$(stat -c %a "$prop")" = 640 ] && [ "$(ls -1A "$live")" = "$(printf 'bin\nmodule.prop')" ]; then
    test_pass
else
    test_fail "替换失败后应保留原通道、清理临时文件并报告不可用"
fi

for old in fresh stable dev other unknown removed duplicate; do
    test_start "安装时仅从同 ID 且地址完全匹配的旧模块继承开发通道 ($old)"
    channel_fixture "$stage" || { test_fail "准备安装包失败"; continue; }
    [ "$old" = fresh ] || mkdir -p "$live"
    want="$stable"
    case "$old" in
        fresh) channel_prop "$dev" > "$stage/module.prop" ;;
        stable) channel_prop "$stable" > "$prop" ;;
        dev) channel_prop "$dev" > "$prop"; want="$dev" ;;
        other) channel_prop "$dev" other > "$prop" ;;
        unknown) channel_prop "$dev.extra" > "$prop" ;;
        removed) channel_prop "$dev" > "$prop"; touch "$live/remove" ;;
        duplicate) channel_prop "$dev" > "$prop"; echo "updateJson=$dev" >> "$prop" ;;
    esac
    # 旧版本的额外元数据不能被复制进新包，安装过程也不能改动当前版本。
    if [ -f "$prop" ]; then echo 'author=previous' >> "$prop"; cp "$prop" "$live/original"; fi
    if fixture_runtime_manifest "$stage" && MODPATH="$stage" HNC_ABI_OVERRIDE=arm64-v8a sh "$HNC_REPO_ROOT/customize.sh" > "$HNC_TEST_DIR/install.log" &&
        channel_prop "$want" | cmp -s - "$stage/module.prop" &&
        { [ "$old" = fresh ] && [ ! -e "$prop" ] || cmp -s "$live/original" "$prop"; }; then
        test_pass
    else
        test_fail "安装后的模块元数据不符合预期 ($old)"
    fi
done
