#!/system/bin/sh
# 只在 mkdir(reclaim) 的边界插入另一个写者，目录操作与加锁/解锁都走真实实现。
. "$HNC_REPO_ROOT/bin/tc_ownership.sh"

for protocol in owner legacy; do
    test_start "$protocol 旧锁回收者在换代后不得给新写者创建 reclaim 或阻塞释放"
    (
        HNC_DIR="$HNC_TEST_DIR"
        unset HNC_TC_LOCK_HELD _HNC_TC_OWNER
        path="$HNC_DIR/run/tc_action.lock"
        original=$PWD
        mkdir "$path" || exit 1
        if [ "$protocol" = legacy ]; then
            echo 99999999 > "$path/pid"
            echo 1 > "$path/ts"
        else
            echo '99999999 dead 1' > "$path/owner"
        fi
        mkdir() {
            case "$1" in
                reclaim|*/reclaim)
                    # 旧 owner 已读完。另一个进程隔离旧目录，持有同名新锁。
                    command mv "$path" "$path.old" && tc_lock_enter apply || return 1
                    command mkdir "$@" || return 1
                    [ ! -d "$path/reclaim" ] || echo bad > "$HNC_DIR/leak"
                    if tc_lock_release; then echo ok > "$HNC_DIR/release"
                    else echo blocked > "$HNC_DIR/release"; fi
                    return 0 ;;
                *) command mkdir "$@" ;;
            esac
        }
        if tc_lock_reclaim "$path" "$(date +%s)" "$protocol" v6; then exit 1; fi
        printf 'generation=%s release=%s\n' "$protocol" "$(cat "$HNC_DIR/release")"
        [ "$PWD" = "$original" ] && [ ! -e "$HNC_DIR/leak" ] &&
            grep -qx ok "$HNC_DIR/release" && [ ! -e "$path" ] &&
            [ ! -e "$path.old/reclaim" ] || exit 1
        if [ "$protocol" = legacy ]; then grep -qx 99999999 "$path.old/pid"
        else grep -qx '99999999 dead 1' "$path.old/owner"; fi
    ) && test_pass || test_fail "迟到的回收请求污染新目录，或误清理另一代的文件"
done

test_start "过期锁内的 reclaim 软链指向外部目录时禁止删除其 owner"
(
    path="$HNC_TEST_DIR/run/tc_action.lock"
    mkdir "$path" || exit 1
    echo '99999999 dead 1' > "$path/owner"
    echo 99999999 > "$HNC_TEST_DIR/data/owner"
    ln -s "$HNC_TEST_DIR/data" "$path/reclaim" || exit 1
    if tc_lock_reclaim "$path" "$(($(date +%s)+30))"; then exit 1; fi
    [ -L "$path/reclaim" ] && grep -qx 99999999 "$HNC_TEST_DIR/data/owner" &&
        grep -qx '99999999 dead 1' "$path/owner"
) && test_pass || test_fail "回收者沿软链清理了不属于它的文件"

test_start "无 owner 的锁仍遵守写入宽限，过期后能从相对路径回收"
(
    cd "$HNC_TEST_DIR/run" || exit 1
    mkdir orphan || exit 1
    before=$PWD
    epoch=$(stat -c %Y orphan) || exit 1
    if tc_lock_reclaim orphan "$((epoch+24))"; then exit 1; fi
    [ -d orphan ] && tc_lock_reclaim orphan "$((epoch+25))" &&
        [ ! -e orphan ] && [ "$PWD" = "$before" ]
) && test_pass || test_fail "回收时间或目录范围错误"

test_start "创建锁后挂起的申请者不可覆盖已登记的新 owner，失败时也不能清理它"
(
    HNC_DIR="$HNC_TEST_DIR"
    unset HNC_TC_LOCK_HELD _HNC_TC_OWNER
    path="$HNC_DIR/run/tc_action.lock"
    mkdir() {
        command mkdir "$@" || return 1
        [ "$1" != "$path" ] || {
            # 在持有者首次写入前，模拟其过宽限后被接管。
            command mv "$path" "$path.old" && command mkdir "$path" &&
                echo "$$ next 2" > "$path/owner"
        }
    }
    if tc_lock_enter delayed; then exit 1; fi
    grep -qx "$$ next 2" "$path/owner"
) && test_pass || test_fail "先前的 mkdir 不代表当前仍然拥有该目录"

test_start "回收者登记前 claim 再次换代时必须保留新 claim 身份"
(
    path="$HNC_TEST_DIR/run/tc_action.lock"
    mkdir "$path" || exit 1
    echo '99999999 dead 1' > "$path/owner"
    mkdir() {
        command mkdir "$@" || return 1
        case "$1" in
            reclaim|*/reclaim)
                command rmdir "$1" && command mkdir "$1" && echo 1 > "$1/owner" ;;
        esac
    }
    if tc_lock_reclaim "$path" "$(date +%s)"; then exit 1; fi
    grep -qx 1 "$path/reclaim/owner" && grep -qx '99999999 dead 1' "$path/owner"
) && test_pass || test_fail "另一个回收者已成功登记仍被移走"

for member in owner pid; do
    test_start "空目录接管和迟到的 $member 登记只能有一个成功"
    (
        path="$HNC_TEST_DIR/run/orphan"
        mkdir "$path" || exit 1
        mv() {
            if (set -C; printf '%s\n' "$$" > "$1/$member") 2>/dev/null; then
                echo registered > "$HNC_TEST_DIR/late"
            fi
            command mv "$@"
        }
        tc_lock_reclaim "$path" "$(($(date +%s)+30))" "$member" v6 &&
            [ ! -e "$HNC_TEST_DIR/late" ] && [ ! -e "$path" ] &&
            [ -z "$(ls -A "$HNC_TEST_DIR/run")" ]
    ) && test_pass || test_fail "最后一次核验与隔离目录之间仍接受登记，或隔离后有残留"
done

test_start "隔离旧锁后发现未知内容，必须保留文件且不报告清理成功"
(
    path="$HNC_TEST_DIR/run/tc_action.lock"
    mkdir "$path" || exit 1
    echo '99999999 dead 1' > "$path/owner"
    echo keep > "$path/unrelated"
    if tc_lock_reclaim "$path" "$(date +%s)"; then exit 1; fi
    set -- "$HNC_TEST_DIR/run"/*
    [ "$#" = 1 ] && grep -qx keep "$1/unrelated"
) && test_pass || test_fail "未知内容被删除或发生假成功"


for mode in empty young live malformed; do
    test_start "热点操作零字节登记的宽限与恢复 ($mode)"
    (
        HNC_DIR="$HNC_TEST_DIR"
        HNC_COMPAT_LIB=1 . "$HNC_REPO_ROOT/bin/hnc_compat.sh"
        path="$HNC_DIR/run/hotspot_radio.lock"
        mkdir "$path" || exit 1
        case "$mode" in
            empty|young) : > "$path/owner" ;;
            live) echo "$$ radio 1" > "$path/owner" ;;
            malformed) printf '99999999 radio 1\nsecond\n' > "$path/owner" ;;
        esac
        [ "$mode" = young ] || touch -t 200101010000 "$path" || exit 1
        if hnc_hotspot_lock radio; then
            trap - EXIT
            [ "$mode" = empty ] && hnc_hotspot_unlock && [ ! -e "$path" ]
        else
            [ "$mode" != empty ] && [ -f "$path/owner" ] && [ ! -d "$path/reclaim" ]
        fi
    ) && test_pass || test_fail "热点锁未按原 5 秒宽限恢复，或误认活锁/损坏登记"
done
