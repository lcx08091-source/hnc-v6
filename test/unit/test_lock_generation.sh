#!/system/bin/sh
# 全局锁以及单设备锁共用 _try_reclaim_stale。只在临时目录内切换两次系统调用的顺序。
for mode in replaced delayed unknown; do
    test_start "全局锁接管保留并发登记和未知数据 ($mode)"
    (
        HNC_DIR="$HNC_TEST_DIR"
        unset HNC_LOCK_HOOK HNC_GATE_HELD HNC_LOCK_HOLDER_PID
        . "$HNC_REPO_ROOT/bin/hnc_lock.sh"
        original=$PWD
        path="$GATE_LOCK"
        mkdir "$path" && touch -t 200101010000 "$path" || exit 1
        case "$mode" in
            replaced)
                mkdir() {
                    command mkdir "$@" || return 1
                    if [ "$1" = "$path.reclaim" ]; then
                        command mv "$path" "$path.old" && command mkdir "$path" || return 1
                    fi
                } ;;
            delayed)
                rm() {
                    # 模拟在接管者最后一次核验和清理之间，最初的进程终于完成登记。
                    if (set -C; echo "$$" > "$path/pid") 2>/dev/null; then
                        echo ok > "$HNC_TEST_DIR/late"
                    fi
                    command rm "$@"
                } ;;
            unknown)
                echo keep > "$path/unrelated"
                echo 99999999 > "$path/pid" ;;
        esac
        rc=0
        _try_reclaim_stale "$path" || rc=$?
        [ "$PWD" = "$original" ] && [ ! -e "$path.reclaim" ] || exit 1
        case "$mode" in
            replaced) [ "$rc" != 0 ] && [ -d "$path" ] && [ -d "$path.old" ] ;;
            delayed) [ "$rc" = 0 ] && [ ! -e "$HNC_TEST_DIR/late" ] && [ ! -e "$path" ] ;;
            unknown) [ "$rc" != 0 ] && grep -qx keep "$path/unrelated" ;;
        esac
    ) && test_pass || test_fail "接管覆盖并发持有者、误报成功或残留回收标记"
done

for mode in missing dead young live; do
    test_start "全局锁的回收者中断或仍在工作 ($mode)"
    (
        HNC_DIR="$HNC_TEST_DIR"
        . "$HNC_REPO_ROOT/bin/hnc_lock.sh"
        guard="$GATE_LOCK.reclaim"
        mkdir "$GATE_LOCK" "$guard" || exit 1
        echo 99999999 > "$GATE_LOCK/pid"
        case "$mode" in
            dead) echo 99999999 > "$guard/pid" ;;
            live) echo "$$" > "$guard/pid" ;;
        esac
        [ "$mode" = young ] || touch -t 200101010000 "$guard" || exit 1
        rc=0
        _try_reclaim_stale "$GATE_LOCK" || rc=$?
        case "$mode" in
            missing|dead) [ "$rc" = 0 ] && [ ! -e "$GATE_LOCK" ] && [ ! -e "$guard" ] ;;
            young|live)
                [ "$rc" != 0 ] && [ -d "$guard" ] && grep -qx 99999999 "$GATE_LOCK/pid" &&
                    { [ "$mode" = young ] || grep -qx "$$" "$guard/pid"; } ;;
        esac
    ) && test_pass || test_fail "回收互斥状态不正确"
done

# 在独立目录内执行真实守卫的锁函数。用命令函数固定先后次序，不靠进程间延时碰运气。
for mode in replaced delayed legacy; do
    test_start "加速守卫回收旧锁时保留新持有者，兼容旧时间戳 ($mode)"
    (
        HNC_DIR="$HNC_TEST_DIR"
        RUN="$HNC_DIR/run"
        HNC_TEST_MODE=1
        HNC_GUARD_LOCK_TICKS=1
        unset HNC_OFFLOAD_GUARD_LOCK_HELD
        now_s() { date +%s; }
        sed -n '/^OG_LOCK=/,/^case /{ /^case /!p; }' "$HNC_DIR/bin/hnc_offload_guard.sh" > "$HNC_DIR/lock-test.sh"
        . "$HNC_DIR/lock-test.sh" || exit 1
        if [ "$mode" != delayed ]; then
            mkdir "$OG_LOCK" && echo 99999999 > "$OG_LOCK/pid" && echo 1 > "$OG_LOCK/ts" || exit 1
        fi
        replace_owner() {
            command mv "$OG_LOCK" "$OG_LOCK.old" && command mkdir "$OG_LOCK" &&
                echo "$$" > "$OG_LOCK/pid" && echo keep > "$OG_LOCK/owned"
        }
        mkdir() {
            command mkdir "$@" || return 1
            if [ "$mode" = replaced ] && [ "$1" = "$OG_LOCK.reclaim" ]; then
                replace_owner
            elif [ "$mode" = delayed ] && [ "$1" = "$OG_LOCK" ]; then
                echo 99999998 > "$OG_LOCK/pid"
            fi
        }
        mv() {
            if [ "$mode" = replaced ] && [ "$1" = "$OG_LOCK" ]; then replace_owner || return 1; fi
            command mv "$@"
        }
        rc=0
        og_lock || rc=$?
        [ ! -e "$OG_LOCK.reclaim" ] || exit 1
        case "$mode" in
            replaced) [ "$rc" != 0 ] && grep -qx "$$" "$OG_LOCK/pid" && grep -qx keep "$OG_LOCK/owned" ;;
            delayed) [ "$rc" != 0 ] && grep -qx 99999998 "$OG_LOCK/pid" ;;
            legacy) [ "$rc" = 0 ] && grep -qx "$$" "$OG_LOCK/pid" && og_unlock && [ ! -e "$OG_LOCK" ] ;;
        esac
    ) && test_pass || test_fail "加速守卫锁发生错误接管、登记覆盖或旧锁未恢复"
done
