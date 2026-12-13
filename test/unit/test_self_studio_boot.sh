#!/system/bin/sh
# 在假 /proc 检验 service.sh 的实际 httpd 启动分支。仅替换守护进程拉起及延时。
studio_boot_case() (
    HNC_DIR="$HNC_TEST_DIR"
    RUN="$HNC_DIR/run"
    DATA_DIR="$HNC_DIR/data"
    HNC_PROC_ROOT="$HNC_DIR/proc"
    mkdir -p "$HNC_PROC_ROOT" "$HNC_DIR/daemon/hnc_httpd"
    . "$HNC_REPO_ROOT/bin/hnc_proc.sh"
    prune_duplicate_httpds() { :; }
    log() { :; }
    sleep() { :; }
    kill() { [ "$1" = -0 ] && [ "$2" = 9000001 ]; }
    enabled_flags="self_capture.enabled self_attrib.enabled auto_expand.enabled auto_promote.enabled self_runtime.json self_studio.poke"
    launch_httpd_safe() {
        for flag in $enabled_flags; do
            [ ! -e "$RUN/$flag" ] || exit 1
        done
        echo started > "$RUN/started"
    }
    if [ "$1" != "missing" ]; then
        touch "$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
        chmod 755 "$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
    fi
    if [ "$1" = "live" ]; then
        mkdir -p "$HNC_PROC_ROOT/9000001"
        printf 'hnc_httpd\000' > "$HNC_PROC_ROOT/9000001/cmdline"
    fi
    echo 9000002 > "$RUN/httpd.pid"
    for flag in $enabled_flags; do
        echo current > "$RUN/$flag"
    done
    echo enabled > "$DATA_DIR/self_capture.optin"
    echo '{"mode":"smart_screen"}' > "$DATA_DIR/self_policy.json"
    sed -n '/^find_live_httpd_by_proc() {/,/^# .*dpid_launcher.choice /p' "$HNC_REPO_ROOT/service.sh" > "$HNC_DIR/boot.sh"
    . "$HNC_DIR/boot.sh"
    for flag in $enabled_flags; do
        if [ "$1" = "live" ]; then
            [ "$(cat "$RUN/$flag")" = current ] || exit 1
        else
            [ ! -e "$RUN/$flag" ] || exit 1
        fi
    done
    [ -s "$DATA_DIR/self_capture.optin" ] && [ -s "$DATA_DIR/self_policy.json" ] || exit 1
    if [ "$1" = "cold" ]; then
        [ -e "$RUN/started" ] || exit 1
    else
        [ ! -e "$RUN/started" ] || exit 1
    fi
    # 后续 dpid 拉起阶段不得绕过屏幕或到期策略重写运行标志。
    ! sed -n '/^DPID_BIN=/,$p' "$HNC_REPO_ROOT/service.sh" | grep -q 'self_capture.enabled'
)
test_start "自训启动：清除冷启动残留，不重放亮屏采集许可"
studio_boot_case cold && test_pass || test_fail "冷启动误开自训"
test_start "自训启动：PID 文件失效时也保留正在运行的 httpd 开关"
studio_boot_case live && test_pass || test_fail "误清热启动开关"
test_start "自训启动：httpd 缺失时 dpid 不沿用残留标志"
studio_boot_case missing && test_pass || test_fail "httpd 缺失仍启用采集"
