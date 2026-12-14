#!/system/bin/sh
# 每个场景只替换时钟和休眠，目录、PID 所有权、重入、让步均走实际锁。
# 实际时间约束另由 test_locks.sh 验证。
check_lock_budget() (
    mode=$1
    HNC_DIR="$HNC_TEST_DIR/budget-$mode"
    export HNC_DIR
    unset HNC_GATE_HELD HNC_LOCK_HOLDER_PID HNC_LOCK_HOOK
    . "$HNC_REPO_ROOT/bin/hnc_lock.sh"

    mac=aa:bb:cc:dd:ee:07
    path="$MAC_LOCK_DIR/$mac"
    case "$mode" in behind|skip|late|full) held=$GATE_LOCK ;; *) held=$path ;; esac
    mkdir "$held" || exit 1
    holder=$$
    case "$mode" in skip|late) holder=99999999 ;; esac
    if [ "$mode" = unreadable ]; then ls() { return 1; }; fi
    if [ "$mode" = replaced ] || [ "$mode" = replaced_empty ]; then
        # 防止把换主后的空名单当成自己已独占，或在失败清理时拆别人的锁。
        ls() {
            echo 1 > "$GATE_LOCK/pid" || return 1
            [ "$mode" = replaced_empty ]
        }
    fi
    echo "$holder" > "$held/pid" || exit 1
    calls=0
    # 通过 shell 函数注入，不为生产脚本增加可配置的时钟文件。
    usleep() { return 127; }
    sleep() {
        case "$mode" in
            denied) calls=$((calls+1)); return 1 ;;
            behind|drain|late|full) [ "$1" = 1 ] || return 1 ;;
        esac
        calls=$((calls+1))
    }
    _lock_clock() {
        case "$mode" in
            behind|drain|denied|unreadable|replaced|replaced_empty) return 1 ;;
            skip) elapsed=$((calls * 125)) ;;
            late|full) elapsed=$((calls * 410)) ;;
            slow) elapsed=$((calls * 80)) ;;
            lost)
                [ "$calls" -le 1 ] || return 1
                elapsed=$((calls * 400)) ;;
        esac
        _hl_sec=$((90000000 + elapsed / 100))
        _hl_cs=$((elapsed % 100))
    }
    rc=0
    case "$mode" in
        drain|unreadable|replaced|replaced_empty) gate_lock || rc=$? ;;
        *) mac_lock "$mac" || rc=$? ;;
    esac
    echo "$mode rc=$rc calls=$calls"
    if [ "$mode" = skip ] || [ "$mode" = late ]; then
        expected=2
        [ "$mode" != late ] || expected=1
        [ "$rc" = 0 ] && [ "$calls" = "$expected" ] && [ ! -e "$GATE_LOCK" ] &&
            [ "$(cat "$path/pid")" = "$$" ] && mac_unlock "$mac" && [ ! -e "$path" ]
        exit $?
    fi
    [ "$rc" = 11 ] && [ "$(cat "$held/pid")" = "$holder" ] || exit 1
    case "$mode" in
        replaced|replaced_empty) [ "$(cat "$GATE_LOCK/pid")" = 1 ] && [ "$calls" = 0 ]; exit $? ;;
    esac
    if [ "$held" = "$GATE_LOCK" ]; then
        [ ! -e "$path" ] || exit 1
    else
        [ ! -e "$GATE_LOCK" ] || exit 1
    fi
    case "$mode" in
        behind|drain) [ "$calls" = 5 ] ;;
        slow) [ "$calls" = 7 ] ;;
        lost) [ "$calls" = 11 ] ;;
        denied) [ "$calls" = 2 ] ;;
        full) [ "$calls" = 1 ] ;;
        unreadable) [ "$calls" = 0 ] ;;
    esac
)

for scenario in behind drain slow lost denied skip late full unreadable replaced replaced_empty; do
    case "$scenario" in
        behind) desc="MAC 等全局锁，仅整秒休眠且无时钟" ;;
        drain) desc="全局锁等待活跃 MAC 超时，仅释放自己的门锁" ;;
        slow) desc="每次调度需 800ms，计入等待时间" ;;
        lost) desc="4 秒后时钟失效，保留已耗时长" ;;
        denied) desc="无法休眠时保留持有者并停止空转" ;;
        late) desc="仅整秒休眠，4.1 秒回收死锁后立即重试" ;;
        full) desc="仅整秒休眠，剩余不足一秒时不再休眠" ;;
        replaced) desc="排空时门锁换主且目录读取失败，保留现有持有者" ;;
        replaced_empty) desc="排空时门锁换主且目录读空，不能报告成功" ;;
        unreadable) desc="MAC 锁列表读取失败不能当作无人持锁" ;;
        skip) desc="跨过回收时刻后仍能恢复死进程的门锁" ;;
    esac
    test_start "锁预算：$desc"
    if result=$(check_lock_budget "$scenario" 2>&1); then
        test_pass
    else
        test_fail "$result"
    fi
done
