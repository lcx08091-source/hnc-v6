#!/system/bin/sh
# hnc_lock.sh — HNC v3.9.2 Patch 0 锁管理库
#
# 提供两种锁原语,用门禁(gate)模式协调:
#   - mac_lock / mac_unlock    per-MAC 独占锁(允许不同 MAC 并发)
#   - gate_lock / gate_unlock  全局独占锁(等所有 per-MAC 释放)
#
# 协议:
#   per-MAC 写操作流程:
#     1. 等 gate/ 不存在
#     2. mkdir mac/$MAC/
#     3. 二次检查 gate/ 不存在(关闭 1→2 之间的 race window)
#     4. 执行
#     5. rmdir mac/$MAC/
#
#   gate 操作流程:
#     1. mkdir gate/
#     2. 等所有 mac/*/ 释放(5 秒超时)
#     3. 执行
#     4. rmdir gate/
#
# 失败策略:
#   - 5 秒超时 → 返回 11(调用方可选择重试或放弃)
#   - gate 超时等 per-MAC 时保守让步(rmdir gate 并返回 11,不强拆 per-MAC)
#   - stale 锁(PID 已死)在等待约 2 秒后自动回收
#
# gate 传递(v5.9.0):
#   gate 持有者(如 tc_manager restore)fork 出的子进程(iptables_manager
#   mark/blacklist_add)需要 mac_lock,而 mac_lock 见 gate 目录会等满 5 秒
#   退 11 —— gate 持有者调自己的下游必死锁超时。仿 v5.32 前 json 子系统的
#   HNC_JSON_OUTER_LOCK_HELD 先例:持有者 gate_lock 成功后
#   export HNC_GATE_HELD=<gate 持有者 pid>,mac_lock 仅当该值与 gate/pid
#   文件内容一致时才豁免门禁等待(防 stale env 冒领别人的 gate);
#   per-MAC 目录锁本身照常获取,"单 MAC 单写者"不变量不放松。
#
# 用法(在其他 shell 脚本里 source):
#   . "$HNC_DIR/bin/hnc_lock.sh"
#   mac_lock "$mac" || exit 11
#   ... do work ...
#   mac_unlock "$mac"
#
# 也支持独立运行,供单测调用:
#   sh hnc_lock.sh mac_lock aa:bb:cc:dd:ee:01
#   sh hnc_lock.sh gate_lock

# PATH 健壮性(保持和项目其他 shell 一致)
[ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ] && \
    export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH

HNC_DIR=${HNC_DIR:-/data/local/hnc}
LOCK_ROOT="$HNC_DIR/run/lock"
MAC_LOCK_DIR="$LOCK_ROOT/mac"
GATE_LOCK="$LOCK_ROOT/gate"

# 加速守卫只借用旧锁回收逻辑，卸载后重试无需创建其他锁目录。
[ "${_hnc_reclaim_only:-}" = 1 ] || mkdir -p "$MAC_LOCK_DIR" 2>/dev/null

# ═══ 内部工具 ═══════════════════════════════════════════════════

# 竞争等待按阶段计时。使用 shell 内建读 CLOCK_BOOTTIME，避免调整墙钟或
# 每轮 fork 影响截止时间。变量由 mac_lock/gate_lock 局部声明，两阶段单独重置。
_lock_clock() {
    local sec frac rest
    { IFS='. ' read -r sec frac rest < /proc/uptime; } 2>/dev/null || return 1
    case "$sec" in ''|0?*|*[!0-9]*|??????????*) return 1 ;; esac
    case "$frac" in [0-9][0-9]) ;; *) return 1 ;; esac
    _hl_sec=$sec
    _hl_cs=$((1$frac - 100))  # 08、09 也按十进制解析
}

_lock_begin() {
    _hl_used=0
    _hl_next=200
    _hl_start=
    if _lock_clock; then
        _hl_start=$_hl_sec
        _hl_initial=$_hl_cs
    fi
}

_lock_pending() {
    [ "$_hl_used" -lt 500 ] || return 1
    if [ -n "$_hl_start" ] && _lock_clock; then
        local delta=$((_hl_sec - _hl_start))
        [ "$delta" -le 5 ] || return 1
        # 只把秒差换算成厘秒，避免长 uptime 在 32 位 shell 上溢出。
        delta=$((delta * 100 + _hl_cs - _hl_initial))
        if [ "$delta" -gt "$_hl_used" ]; then _hl_used=$delta; fi
    fi
    [ "$_hl_used" -lt 500 ]
}

# 休眠前也检查预算。读不到 uptime 时仍累计已花的睡眠时间，最多 50 轮。
_lock_pause() {
    _lock_pending || return 1
    if usleep 100000 2>/dev/null || sleep 0.1 2>/dev/null; then
        _hl_used=$((_hl_used + 10))
    elif [ "$_hl_used" -le 400 ] && sleep 1; then
        _hl_used=$((_hl_used + 100))
    else
        return 1
    fi
}

_lock_reclaim_due() {
    [ "$_hl_used" -ge "$_hl_next" ] || return 1
    _hl_next=$(((_hl_used / 100 + 1) * 100))
    _try_reclaim_stale "$1" && [ ! -e "$1" ] && [ ! -L "$1" ]
}

# 测试 hook 点。生产模式 HNC_LOCK_HOOK 未设置 → 立即返回(零开销分支)
# 测试模式下主测试 touch $HNC_LOCK_HOOK.<label> 让 worker 卡住,
# 然后 rm 该文件放行。worker 进入 hook 时 touch .ack 文件
# 通知主测试"我已到达并被挂起",消除主测试的时序假设。
_hook() {
    [ -z "${HNC_LOCK_HOOK:-}" ] && return 0
    local hook_file="$HNC_LOCK_HOOK.$1"
    local ack_file="${hook_file}.ack"
    if [ -e "$hook_file" ]; then
        touch "$ack_file"  # Ack: 告诉主测试 worker 已就位
        local waited=0
        while [ -e "$hook_file" ] && [ $waited -lt 500 ]; do
            usleep 10000 2>/dev/null || sleep 1
            waited=$((waited+1))
        done
    fi
}

# MAC 地址规范化 + 严格白名单
# 拒绝 ../ / 空 / 带 shell metachar / 长度不对的输入
# 防止通过目录名攻击创建任意锁目录
# 成功输出小写 MAC 到 stdout,失败 stderr 报错并 rc=1
_mac_sanitize() {
    local raw=$1
    [ -z "$raw" ] && { echo "mac_sanitize: empty" >&2; return 1; }
    local m=$(echo "$raw" | tr 'A-Z' 'a-z' 2>/dev/null)
    case "$m" in
        [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f])
            echo "$m"
            return 0 ;;
        *)
            echo "mac_sanitize: invalid mac '$raw'" >&2
            return 1 ;;
    esac
}

# 检查 stale 锁(锁目录存在但持有者 PID 已死)
# 返回 0 = 成功回收 stale 锁
# 返回 1 = 锁还活着(PID 存活或 PID 文件刚写未完成),不要拆
#
# rc3.1.34 修 #27/#22: 之前空 PID 文件场景永远 return 1, 如果某进程 mkdir
# lockdir 成功但在 `echo $$ > pid` 之前崩了 (kill -9 / OOM 杀子进程 / 父进程
# trap 异常退出绕过 EXIT trap), pid 文件永远不会出现, 锁永久卡住. 之前其他
# 进程要等到 5s 才超时返 11, 但**下次**
# 调用还是同样卡 5s, 模块整体被一个被遗忘的 lockdir 永久拖累.
#
# 修法: 用 lockdir mtime 判断空 PID 持续多久. 正常进程 mkdir → echo 之间是
# μs 级, 5 秒以上仍然空 PID 必然是异常退出. 用 stat -c %Y (busybox / coreutils
# 都支持). Android 普遍 toybox/busybox 都 OK.
_try_reclaim_stale() (
    local lockdir=$1 holder="" holder2 broken=0 missing=0 rc=1 mtime now
    case "$lockdir" in '') return 1 ;; /*) ;; *) lockdir="$PWD/$lockdir" ;; esac
    # 工作目录固定初次观察到的锁，外层仍与 Go 共用同名 .reclaim。
    [ ! -L "$lockdir" ] && CDPATH= cd -P "$lockdir" 2>/dev/null || return 1
    [ . -ef "$lockdir" ] && [ ! -L "$lockdir" ] && [ ! -L ./pid ] || return 1
    if [ -e ./pid ]; then
        [ -f ./pid ] && holder=$(cat ./pid 2>/dev/null) || return 1
    else
        missing=1
    fi
    case "$holder" in ''|0|*[!0-9]*) broken=1 ;; esac
    if [ "$broken" = 1 ]; then
        mtime=$(stat -c %Y . 2>/dev/null) && now=$(date +%s) || return 1
        case "$mtime" in ''|0*|*[!0-9]*) return 1 ;; esac
        [ $((now-mtime)) -gt 5 ] || return 1
    elif kill -0 "$holder" 2>/dev/null || [ -d "/proc/$holder" ]; then
        return 1
    fi
    # 回收者也可能中断。记录它的 PID，旧版空 guard 沿用五秒写入宽限。
    # 最多再处理一层；不为 guard 自身反复创建下一层回收目录。
    local guard="${lockdir}.reclaim"
    if [ "${2:-}" != guard ]; then
        if ! mkdir "$guard" 2>/dev/null; then
            _try_reclaim_stale "$guard" guard && mkdir "$guard" 2>/dev/null || return 1
        fi
        [ ! -L "$guard" ] && [ ! -e "$guard/pid" ] && [ ! -L "$guard/pid" ] &&
            (set -C; echo "$$" > "$guard/pid") 2>/dev/null || return 1
    fi
    # 旧版加速锁只额外写 ts。其他类型仍只清理原有的 depth，未知内容一律保留。
    local extra=./depth
    [ "$lockdir" = "$HNC_DIR/run/offload_guard.lock" ] && extra=./ts
    # mkdir 后中断的锁需要与迟到的 set -C 登记竞争。仅当初次确实缺少 pid
    # 时占位，已有持有者、代次变化或未读到原值都必须让步。
    if [ . -ef "$lockdir" ] && [ ! -L "$lockdir" ] && [ ! -L ./pid ] &&
        { [ "$missing" = 0 ] || (set -C; : > ./pid) 2>/dev/null; } &&
        [ -f ./pid ] && holder2=$(cat ./pid 2>/dev/null) && [ "$holder2" = "$holder" ] &&
        { [ "$broken" = 1 ] || { ! kill -0 "$holder" 2>/dev/null && [ ! -d "/proc/$holder" ]; }; } &&
        [ ! -L "$extra" ] && { [ ! -e "$extra" ] || [ -f "$extra" ]; } &&
        rm -f "$extra" ./pid 2>/dev/null && [ . -ef "$lockdir" ] && rmdir "$lockdir" 2>/dev/null; then
        rc=0
    fi
    if [ "${2:-}" != guard ]; then
        [ ! -L "$guard" ] && [ -f "$guard/pid" ] && [ ! -L "$guard/pid" ] &&
            [ "$(cat "$guard/pid" 2>/dev/null)" = "$$" ] &&
            rm -f "$guard/pid" && rmdir "$guard" 2>/dev/null || return 1
    fi
    return "$rc"
)

# ═══ per-MAC 锁 ═════════════════════════════════════════════════

# v5.9.0 gate 传递: 调用链上游是否持有 gate(见文件头"gate 传递"一节)。
# 仅当 env 声称的持有者与 gate/pid 文件内容一致时才算数,
# 防止 stale/伪造 env 在别人持 gate 时冒领豁免。
_gate_owner_is() {
    [ -n "$1" ] && [ -d "$GATE_LOCK" ] && [ ! -L "$GATE_LOCK" ] &&
        [ -f "$GATE_LOCK/pid" ] && [ ! -L "$GATE_LOCK/pid" ] &&
        [ "$(cat "$GATE_LOCK/pid" 2>/dev/null)" = "$1" ]
}

_gate_held_by_caller() {
    _gate_owner_is "${HNC_GATE_HELD:-}"
}

# mac_lock <mac>
# 成功: rc=0,锁已持有
# 失败: rc=1 (mac 非法) 或 rc=11 (超时)
mac_lock() {
    local mac
    mac=$(_mac_sanitize "$1") || return 1

    local lockdir="$MAC_LOCK_DIR/$mac"
    local _hl_sec _hl_cs _hl_start _hl_initial _hl_used _hl_next

    _lock_begin
    while _lock_pending; do
        # 1. 门禁检查: gate 被占 → 等(v5.9.0: 上游调用链自己持 gate 则豁免)
        if [ -d "$GATE_LOCK" ] && ! _gate_held_by_caller; then
            _lock_reclaim_due "$GATE_LOCK" && continue
            _lock_pause || break
            continue
        fi

        # 2. 尝试抢 per-MAC 锁
        if mkdir "$lockdir" 2>/dev/null; then
            if ! (set -C; echo "${HNC_LOCK_HOLDER_PID:-$$}" > "$lockdir/pid") 2>/dev/null; then
                rmdir "$lockdir" 2>/dev/null || true
                return 11
            fi

            # 3. 双重检查: 抢锁过程中 gate 刚好出现?
            # 如果是,让步给 gate,释放自己的 mac 锁(自己链上的 gate 不算)
            if [ -d "$GATE_LOCK" ] && ! _gate_held_by_caller; then
                rm -f "$lockdir/pid"
                rmdir "$lockdir" 2>/dev/null
                _lock_pause || break
                continue
            fi

            # 4. 测试 hook(生产无开销)
            _hook "after_mac_acquire"

            return 0
        fi

        # 抢锁失败(别人占着): 等待约 2 秒后检查 stale，之后每秒重查
        # (回移自 5.9.91 分叉线: 原来只在第 20 轮查一次,长等待期间持锁者
        # 恰好崩溃会白等到底)
        _lock_reclaim_due "$lockdir" && continue

        _lock_pause || break
    done

    return 11  # 超时
}

# mac_unlock <mac>
# 非严格: 即使锁不是自己的或已不存在,也返回 0
# 设计考虑: 调用方退出路径多,unlock 报错反而掩盖真正的错误
mac_unlock() {
    local mac
    mac=$(_mac_sanitize "$1") || return 0
    local lockdir="$MAC_LOCK_DIR/$mac"
    [ ! -L "$lockdir" ] && [ ! -L "$lockdir/pid" ] && [ -f "$lockdir/pid" ] || return 0
    [ "$(cat "$lockdir/pid" 2>/dev/null)" = "${HNC_LOCK_HOLDER_PID:-$$}" ] || return 0
    rm -f "$lockdir/pid" 2>/dev/null
    rmdir "$lockdir" 2>/dev/null
    return 0
}

# ═══ gate 全局锁 ════════════════════════════════════════════════

# gate_lock
# 成功: rc=0
# 失败: rc=11 (超时)
# 超时分两种:
#   - 抢 gate/ 本身超时(别的全局操作持有)
#   - 抢到 gate/ 但等 mac/*/ 释放超时(有 per-MAC 操作卡住)
# 两种都保守让步: 释放 gate(如果已抢到)再返回 11
_HNC_LOCK_CLI=0
_HNC_GATE_AUTO_HELD=0

gate_lock() {
    local _hl_sec _hl_cs _hl_start _hl_initial _hl_used _hl_next
    local acquired=0  # 明确标记是否真的通过 mkdir 抢到锁
    local _cur_holder="${HNC_LOCK_HOLDER_PID:-$$}"

    # v5.40 W4 [RISK-04]: 同进程/同调用链重入安全保护(_gate_held_by_caller)
    # 若调用链上游或本进程已持有 gate, 递增重入深度立即放行, 避免自阻塞死锁!
    if _gate_held_by_caller; then
        local _d
        _d=$(cat "$GATE_LOCK/depth" 2>/dev/null)
        case "$_d" in ''|*[!0-9]*) _d=0 ;; esac
        echo $((_d + 1)) > "$GATE_LOCK/depth" 2>/dev/null
        return 0
    fi

    # 阶段 1: 抢 gate/
    _lock_begin
    while _lock_pending; do
        if _gate_held_by_caller; then
            local _d2
            _d2=$(cat "$GATE_LOCK/depth" 2>/dev/null)
            case "$_d2" in ''|*[!0-9]*) _d2=0 ;; esac
            echo $((_d2 + 1)) > "$GATE_LOCK/depth" 2>/dev/null
            return 0
        fi
        if mkdir "$GATE_LOCK" 2>/dev/null; then
            if ! (set -C; echo "$_cur_holder" > "$GATE_LOCK/pid") 2>/dev/null; then
                rmdir "$GATE_LOCK" 2>/dev/null || true
                return 11
            fi
            rm -f "$GATE_LOCK/depth" 2>/dev/null
            acquired=1
            break
        fi

        # stale 检查(同上，首次约 2 秒)
        _lock_reclaim_due "$GATE_LOCK" && continue

        _lock_pause || break
    done

    if [ $acquired -ne 1 ]; then
        return 11  # gate 超时,别的 gate 持有中
    fi

    _hook "after_gate_acquire"

    # 阶段 2: 等所有 per-MAC 释放
    # 注意: 此时已经抢到 gate,新的 mac_lock 会被挡住(步骤 1 检查 gate)
    # 只需要等已经在执行的 per-MAC 自然结束
    local reclaimed=0 dir
    _lock_begin
    while _lock_pending; do
        # ls -A: list 非隐藏文件(包括目录)
        # 2>/dev/null: MAC_LOCK_DIR 不存在时静默
        local active
        active=$(ls -A "$MAC_LOCK_DIR" 2>/dev/null) || break
        _gate_owner_is "$_cur_holder" || return 11
        if [ -z "$active" ]; then
            # 全部释放: source 模式下自动导出 HNC_GATE_HELD, 使同进程嵌套或子脚本调用天然重入安全
            if [ "${_HNC_LOCK_CLI:-0}" != "1" ] && [ -z "${HNC_GATE_HELD:-}" ]; then
                export HNC_GATE_HELD="$_cur_holder"
                _HNC_GATE_AUTO_HELD=1
            fi
            _hook "after_gate_all_clear"
            return 0
        fi

        # 对每个卡住的 mac 锁检查 stale(持有者死了就拆)
        # 这样 gate 不被一个崩溃的 per-MAC 持有者无限卡住
        reclaimed=0
        for dir in "$MAC_LOCK_DIR"/*; do
            [ -d "$dir" ] || continue
            _lock_pending || break 2
            if _try_reclaim_stale "$dir" && [ ! -e "$dir" ]; then reclaimed=1; fi
        done
        # 刚回收最后一把锁时，立即复查列表，避免整秒等待跨过截止时间。
        if [ "$reclaimed" = 1 ]; then
            active=$(ls -A "$MAC_LOCK_DIR" 2>/dev/null) || break
            [ -z "$active" ] && continue
        fi

        _lock_pause || break
    done

    # 等待超时或无法列举时，只能让出本次持有的门锁。
    _gate_owner_is "$_cur_holder" || return 11
    rm -f "$GATE_LOCK/depth" "$GATE_LOCK/pid" 2>/dev/null
    rmdir "$GATE_LOCK" 2>/dev/null
    return 11
}

gate_unlock() {
    if [ -d "$GATE_LOCK" ]; then
        [ ! -L "$GATE_LOCK" ] && [ ! -L "$GATE_LOCK/pid" ] && [ -f "$GATE_LOCK/pid" ] || return 0
        local _d _holder _cur
        _d=$(cat "$GATE_LOCK/depth" 2>/dev/null)
        case "$_d" in ''|*[!0-9]*) _d=0 ;; esac
        if [ "$_d" -gt 0 ] && _gate_held_by_caller; then
            _d=$((_d - 1))
            if [ "$_d" -gt 0 ]; then
                echo "$_d" > "$GATE_LOCK/depth" 2>/dev/null
            else
                rm -f "$GATE_LOCK/depth" 2>/dev/null
            fi
            return 0
        fi
        _holder=$(cat "$GATE_LOCK/pid" 2>/dev/null)
        _cur="${HNC_LOCK_HOLDER_PID:-$$}"
        [ "$_cur" = "$_holder" ] || return 0
    else
        return 0
    fi
    if [ "${_HNC_GATE_AUTO_HELD:-0}" = "1" ]; then
        unset HNC_GATE_HELD _HNC_GATE_AUTO_HELD
    fi
    rm -f "$GATE_LOCK/depth" "$GATE_LOCK/pid" 2>/dev/null
    rmdir "$GATE_LOCK" 2>/dev/null
    return 0
}

# ═══ 独立运行入口(供单测调用) ══════════════════════════════════
# 当被 source 时 $0 是父脚本的名字,下面的 dispatch 不会触发
# 当 `sh hnc_lock.sh <cmd>` 直接调用时,会走到下面
#
# 独立入口模式的陷阱: `sh hnc_lock.sh lock` 子 shell 退出后,
# $$ 这个 PID 就消失了,下次 stale check 会误判成死进程回收锁。
# 解决: 允许通过 --holder <pid> 指定归属 PID(测试场景使用父 shell $$)。
# 未指定时使用 PPID(父进程),这样 `sh hnc_lock.sh gate_lock` 的锁
# 归属给调用方 shell 而不是短命子 shell。
_script_name=$(basename "$0" 2>/dev/null)
case "$_script_name" in
    hnc_lock.sh|hnc_lock)
        _HNC_LOCK_CLI=1
        CMD=$1
        shift 2>/dev/null

        # 可选 --holder <pid> 指定归属进程(测试用)
        HOLDER_PID=""
        if [ "$1" = "--holder" ]; then
            HOLDER_PID=$2
            shift 2
        fi
        # 没指定就用父进程 PID,避免短命子 shell 退出后锁孤立
        [ -z "$HOLDER_PID" ] && HOLDER_PID=$PPID

        # 覆盖内部 acquire 函数的 PID 写入
        # 通过环境变量,在锁实现里读取
        export HNC_LOCK_HOLDER_PID="$HOLDER_PID"

        case "$CMD" in
            mac_lock)   mac_lock   "$@"; exit $? ;;
            mac_unlock) mac_unlock "$@"; exit $? ;;
            gate_lock)  gate_lock;       exit $? ;;
            gate_unlock) gate_unlock;    exit $? ;;
            *)
                echo "Usage: $0 {mac_lock|mac_unlock|gate_lock|gate_unlock} [--holder PID] [mac]" >&2
                exit 1 ;;
        esac
        ;;
esac
