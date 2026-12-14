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
