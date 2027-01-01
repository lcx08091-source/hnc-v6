#!/system/bin/sh
# post-fs-data.sh — 在文件系统挂载后、Zygote启动前执行
# 此阶段主要做目录初始化和文件权限设置

# v5.9.3 BUG-009:引导脚本继承 magiskd/KSU 的 umask=0,裸 `mkdir -p` 建出来的
# 目录就是 0777、裸 `>` 建出来的文件就是 0666 —— 仓库里一处 chmod 777 都没有,
# 真机上那一堆 0777 全是这么来的。这里显式定 umask。
umask 022

MODDIR=${0%/*}
HNC_DIR=/data/local/hnc
sh "$MODDIR/bin/hnc_runtime_sync.sh" boot-check "$MODDIR" "$HNC_DIR" || exit 74

_he_loaded=0
for _he in "${MODDIR:-}/bin/hnc_env.sh" "${HNC_DIR:-/data/local/hnc}/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
    case "$_he" in /bin/hnc_env.sh) continue ;; esac
    if [ -f "$_he" ]; then . "$_he"; _he_loaded=1; break; fi
done
if [ "$_he_loaded" = "0" ] && [ -z "${HNC_SKIP_PATH_HARDENING:-}" ] && [ -z "${HNC_TEST_MODE:-}" ]; then
    export PATH="/system/bin:/system/xbin:/vendor/bin:/apex/com.android.runtime/bin:${PATH:-}:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
fi
unset _he _he_loaded

# v5.40.1: 若当前运行在 hotspot_net_ctl, 立即停用并标记移除残留的旧版 hotspot_network_control,
# 防止紧随其后的 late_start 阶段被旧模块拉起第二份 service.sh 覆盖运行目录。
if [ "$MODDIR" != "/data/adb/modules/hotspot_network_control" ] && [ ! -L "/data/adb/modules/hotspot_network_control" ] &&
    [ -d "/data/adb/modules/hotspot_network_control" ]; then
    for _legacy in /data/adb/modules/hotspot_network_control/disable /data/adb/modules/hotspot_network_control/remove; do
        if [ ! -L "$_legacy" ] && [ ! -e "$_legacy" ]; then
            (set -C; : > "$_legacy") 2>/dev/null || true
        fi
    done
    unset _legacy
fi

# 创建持久化数据目录
mkdir -p "$HNC_DIR/data"
mkdir -p "$HNC_DIR/logs"
mkdir -p "$HNC_DIR/run"
# v5.9.3 BUG-009:已存在的老装机目录不会被 umask 影响(mkdir -p 对已存在目录
# 不改权限),必须显式收。data/ 有 tokens.json、run/ 有 local_admin.secret,
# 两者都是"拿到就等于 root 级写 API"的凭据,只留 root 可进。
# 已核实不影响任何生产路径:HNC 全部组件由 root 拉起,KSU WebUI 走 ksu.exec,
# httpd 读的 index.html 是模块目录的硬编码路径而不是 $HNC_DIR/webroot。
chmod 700 "$HNC_DIR" "$HNC_DIR/data" "$HNC_DIR/logs" "$HNC_DIR/run" 2>/dev/null

# rc3.1.30 Bug A 修复 · 清内核重启跨不过去的运行时状态
# 仅按已识别的内核代次清除目录锁。在 service 热重入、重启升级或厂商重放
# post-fs-data 时，不能 unlink 持有中的 httpd.lock / .json_fd 等 flock 文件。
_hnc_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
case "$_hnc_boot" in ''|*[!a-fA-F0-9-]*) _hnc_boot="" ;; esac
[ "${#_hnc_boot}" = 36 ] || _hnc_boot=""
_hnc_prev=$(cat "$HNC_DIR/data/hnc.boot_id" 2>/dev/null)
_hnc_hot=0
if [ -n "$_hnc_boot" ] && [ "$_hnc_boot" = "$_hnc_prev" ]; then
    _hnc_hot=1
elif [ -z "$_hnc_boot" ] || [ -z "$_hnc_prev" ]; then
    # 旧版本没有代次文件。若可能有服务在运行，优先保留其锁、归属与恢复信息。
    for _hnc_pf in "$HNC_DIR/run"/httpd.pid "$HNC_DIR/run"/hotspotd.pid "$HNC_DIR/run"/watchdog.pid "$HNC_DIR/run"/dpid.pid; do
        [ -f "$_hnc_pf" ] || continue
        _hnc_p=$(cat "$_hnc_pf" 2>/dev/null)
        case "$_hnc_p" in ''|0*|1|*[!0-9]*) continue ;; esac
        if kill -0 "$_hnc_p" 2>/dev/null; then _hnc_hot=1; break; fi
    done
fi
if [ "$_hnc_hot" = 0 ]; then
# 旧 $RUN/hnc_state 是 watchdog 持久化的 "PENDING" / "ACTIVE:<iface>" 状态.
# 内核重启后 iptables/tc/ifb 全空,但这个文件还是 ACTIVE:wlan2 (磁盘持久),
# 导致 watchdog 启动时跳过 do_full_init 永远不恢复规则 (Ling 真机实证:
# 18:30 重启后 watchdog.log 无任何 do_full_init 输出, 谎报 alive=ok).
# 清掉 → watchdog 进 PENDING → 配合 rc3.1.30 watchdog.sh 的"首轮立刻 probe"
# 改动, ~100ms 内跑完 iptables init + tc init + tc restore.
# 同次开机看门狗重启仍需用上次的开机秒和墙钟核实清理期限。
rm -f "$HNC_DIR/run/hnc_state" "$HNC_DIR/run/rule_seen.clock" 2>/dev/null
if [ -n "$_hnc_boot" ]; then
    # 只在冷启动回收自己的旧 PID；同代重入必须保留现有守护进程登记。
    for _hnc_role in httpd watchdog hotspotd dpid dpid.child dpid_guard launcher sentinel service hotspot; do
        rm -f "$HNC_DIR/run/$_hnc_role.pid" 2>/dev/null
    done
    unset _hnc_role
rm -rf "$HNC_DIR/run/hnc_json.lock" "$HNC_DIR/run/json.lock" "$HNC_DIR/run/.rollback-guard" 2>/dev/null
# v5.12: 同理清掉其它"只对本次开机有效"的运行期状态(内核 tc/iptables 已全空):
#   - run/lock(gate / per-MAC 锁)、tc_action.lock: 上次关机时若正持锁,目录连同
#     旧 pid 留下;开机后 PID 被别的活进程复用 → hnc_lock 的 kill -0 判"持有者活着"
#     永不回收 → gate_lock 恒超时,restore / 限速分配全部 rc=11。
#   - tc_root_owned_*: cleanup 据此判断"本次开机 HNC 自建的 root qdisc 才删";
#     跨重启残留会让 cleanup 删掉 ROM 自己的 root qdisc(本次是复用而非自建)。
#   - tc_mq_child_* / tc_qos_fallback / tc_ifindex_*: 上次建树方式与接口 ifindex,
#     跨重启残留会误导 QoS 缩放与 watchdog 的接口重建判断。
#   - v6/(v6_sync 快照)、iface.cache: 上次会话的地址/接口,开机后必须重新探测。
# 冷启动清理上次启停的互斥锁及临时文件，保留 data/hnc.paused。
rm -rf "$HNC_DIR/data/hnc_control.lock" "$HNC_DIR/data/hnc_control.lock.reclaim" 2>/dev/null
rm -f "$HNC_DIR/data/hnc_control.lock.action" "$HNC_DIR"/data/hnc.paused.tmp.* 2>/dev/null
rm -rf "$HNC_DIR/run/tc_tuning" "$HNC_DIR/run/lock" "$HNC_DIR/run/tc_action.lock" "$HNC_DIR/run/v6" \
       "$HNC_DIR/run/stats_v6.lock" "$HNC_DIR/run/app_limits.lock" \
       "$HNC_DIR/run/app_qos.lock" "$HNC_DIR/run/connblock.lock" \
       "$HNC_DIR/run/daemon.spawn" "$HNC_DIR/run/v6_sync.lock" "$HNC_DIR/run/self_firewall.lock" \
       "$HNC_DIR/run/offload_guard.lock" "$HNC_DIR"/run/tc_action.lock.stale.* 2>/dev/null
fi
rm -f "$HNC_DIR"/run/offload_guard.* "$HNC_DIR/run/offload_quota.state" "$HNC_DIR/run/offload_quota.state.tmp" \
      "$HNC_DIR"/run/tc_ingress_* "$HNC_DIR"/run/tc_mirred_* "$HNC_DIR"/run/tc_police_* \
      "$HNC_DIR"/run/tc_ifb_user_* "$HNC_DIR"/run/tc_ifb_owned_* "$HNC_DIR"/run/tc_ifb_root_* "$HNC_DIR"/run/tc_ifb_up_* \
      "$HNC_DIR"/run/tc_limit_repair_[1-9] "$HNC_DIR"/run/tc_limit_repair_[1-9][0-9] \
      "$HNC_DIR"/run/tc_u32_* "$HNC_DIR"/run/tc_netem_* "$HNC_DIR"/run/tc_delay_[0-9]* \
      "$HNC_DIR/run/tc_state.json" "$HNC_DIR/run/tc_cleanup_pending" "$HNC_DIR/run/tc_restore_partial" \
      "$HNC_DIR/run/tc_restore_done" "$HNC_DIR/run/tc_restore_done.working" "$HNC_DIR/run/tc_restore_done.tmp" \
      "$HNC_DIR/run/cleanup_rules.marker" "$HNC_DIR/run/app_limit.dirty.processing" 2>/dev/null
rm -f "$HNC_DIR"/run/tc_class_before_* "$HNC_DIR"/run/tc_class_owned_* "$HNC_DIR"/run/tc_root_owned_* "$HNC_DIR"/run/tc_shaper_active_* "$HNC_DIR"/run/tc_mq_child_* "$HNC_DIR"/run/tc_ifindex_* \
      "$HNC_DIR/run/tc_qos_fallback" "$HNC_DIR/run/iface.cache" \
      "$HNC_DIR/run/tc_restore_pending" "$HNC_DIR/run/tc_restore_pending.working" "$HNC_DIR/run/stats_v6_map" \
      "$HNC_DIR/run/stats_v6_retired" "$HNC_DIR/run/app_limits.full.sig" \
      "$HNC_DIR/run/app_limits.devs" "$HNC_DIR/run/app_limits.targets" "$HNC_DIR/run/app_limits.tree" \
      "$HNC_DIR/run/app_limits.applied.sig" "$HNC_DIR/run/app_limits.full_state.sig" \
      "$HNC_DIR/run/vector_express_state.json" "$HNC_DIR/run/mtk_hwnat.state" \
      "$HNC_DIR/run/clsact.state" "$HNC_DIR/run/tmpfs_unavailable" \
      "$HNC_DIR/run/app_limits.ip6" "$HNC_DIR/run/app_qos.ip6" \
      "$HNC_DIR/run/app_qos.sig" "$HNC_DIR/run/app_qos.state" 2>/dev/null
# v5.26 T2: dpid 守护者选择是本次开机的探测结果。上次会话的 choice(尤其 sentinel
# 救命改写的 direct)不能带进新开机: Go 看门狗比 service.sh 落盘 choice 更早启动,
# 读到旧 direct 会直拉 dpid, 随后 service.sh 又起 launcher → 双 dpid。缺失时看门狗按旧行为。
rm -f "$HNC_DIR/run/dpid_launcher.choice" "$HNC_DIR/run/dpid_launcher.choice.tmp" 2>/dev/null
# v5.33: 「只留一份」—— 设备发现写者开关 / 影子比对 / 演练、shell 扫描的名字缓存与
# pid、dpid 守护的旧开关都没有读者了, 旧版本留下的文件清掉(不清也不影响, 只是免得
# 有人以为改它们还有用)。
rm -f "$HNC_DIR/data/m4_owner" "$HNC_DIR/run/m4_owner.current" "$HNC_DIR/run/wd_m4_drill" \
      "$HNC_DIR/run/devices.go.json" "$HNC_DIR/run/devices.go.json.tmp" \
      "$HNC_DIR/run/m4_shadow.json" "$HNC_DIR/run/wd_m4_shadow.disabled" \
      "$HNC_DIR/run/hostname_cache" "$HNC_DIR/run/detect.pid" "$HNC_DIR/run/arp_hash" \
      "$HNC_DIR/run/wd_m5.disabled" "$HNC_DIR/run/wd_m3.disabled" "$HNC_DIR/run/offload_guard.owner" \
      "$HNC_DIR/run/offload_guard.pid" "$HNC_DIR/run/clsact_wd.pid" \
      "$HNC_DIR/run/wd_native.disabled" "$HNC_DIR/run/httpd_bind_ip" "$HNC_DIR/run/httpd.wanted" \
      "$HNC_DIR/run/json_legacy_fallback.log" "$HNC_DIR/run/json_legacy_fallback.count" \
      "$HNC_DIR/run/.ahnc_migration_done" "$HNC_DIR/run/dpid_crashflag" "$HNC_DIR/run/dpid.crashflag" \
      "$HNC_DIR/etc/dpi_rules.json" 2>/dev/null
if [ -n "$_hnc_boot" ]; then
    _hnc_tmp="$HNC_DIR/data/.hnc.boot.$$"
    if [ ! -L "$_hnc_tmp" ] && [ ! -e "$_hnc_tmp" ] &&
        (set -C; printf '%s\n' "$_hnc_boot" > "$_hnc_tmp") 2>/dev/null && chmod 600 "$_hnc_tmp"; then
        mv -f "$_hnc_tmp" "$HNC_DIR/data/hnc.boot_id" || rm -f "$_hnc_tmp"
    fi
fi
fi
unset _hnc_boot _hnc_prev _hnc_hot _hnc_pf _hnc_p _hnc_tmp
# 运行目录里从没用过的 api/(模块里就没有)和 test/(测试不进安装包): 空的就删
rmdir "$HNC_DIR/api" "$HNC_DIR/test" 2>/dev/null

# 上轮同步若被中断，先恢复运行文件，随后才允许调用旧版离线命令及制作快照。
if [ -e "$HNC_DIR/.hnc-sync-v1" ] || [ -L "$HNC_DIR/.hnc-sync-v1" ]; then
    sh "$MODDIR/bin/hnc_runtime_sync.sh" recover "$MODDIR" "$HNC_DIR" >> "$HNC_DIR/logs/boot.log" 2>&1 || exit $?
fi
# 事务目录只由本模块整机恢复创建。先回滚中断的事务，再读规则、迁移或制作升级快照。
if [ -e "$HNC_DIR/data/.hnc-restore-v1" ] || [ -L "$HNC_DIR/data/.hnc-restore-v1" ]; then
    HNC_RB_LOG="$HNC_DIR/logs/rollback.log" sh "$MODDIR/bin/hnc_rollback.sh" recover-pending "$MODDIR" "$HNC_DIR" || exit $?
fi

# v5.29 T3 + C005: 升级快照 + 钉住检查, 必须在下面的 runtime sync 之前 —— 本脚本每次开机都
# 比 service.sh 先把模块文件拷进运行目录, 快照放在 service.sh 里打包到的已经是新版;
# post-fs-data 早于 NITZ/NTP 对时, snapshot 将 target=<版本> <epoch> <uptime_sec> <boot_id> 写入
# rollback.observing, 防止随后 NTP 跳变提前击穿 10 分钟观察窗。
# rc=3 = 坏版本已钉住且模块没换新包 → 跳过同步, 用 .prev 恢复过的旧文件开机。
_HNC_RB=0
if [ ! -f "$MODDIR/bin/hnc_rollback.sh" ] && { [ -e "$HNC_DIR/.rollback-runtime" ] || [ -L "$HNC_DIR/.rollback-runtime" ]; }; then
    echo "[HNC] rollback: recovery helper missing, defer startup" >> "$HNC_DIR/logs/boot.log"
    exit 74
fi
if [ -f "$MODDIR/bin/hnc_rollback.sh" ]; then
    HNC_RB_DEFER_VERSION=1 HNC_RB_LOG="$HNC_DIR/logs/rollback.log" sh "$MODDIR/bin/hnc_rollback.sh" snapshot "$MODDIR" "$HNC_DIR"
    _HNC_RB=$?
    if [ "$_HNC_RB" = 75 ]; then
        echo "[HNC] rollback: upgrade busy, defer startup before migration" >> "$HNC_DIR/logs/boot.log"
        exit 75
    fi
    if [ "$_HNC_RB" = 74 ] || [ "$_HNC_RB" -ge 128 ] ||
        [ -e "$HNC_DIR/data/.hnc-restore-v1" ] || [ -L "$HNC_DIR/data/.hnc-restore-v1" ] ||
        [ -e "$HNC_DIR/.rollback-runtime" ] || [ -L "$HNC_DIR/.rollback-runtime" ]; then
        echo "[HNC] rollback: recovery unresolved, defer startup before migration" >> "$HNC_DIR/logs/boot.log"
        exit 74
    fi
    # 兜底确保升级开启的观察窗携带单调秒与 boot_id
    if [ -f "$HNC_DIR/data/rollback.observing" ] && [ -r /proc/uptime ] && [ -r /proc/sys/kernel/random/boot_id ]; then
        _pfd_obs=$(sed -n '1p' "$HNC_DIR/data/rollback.observing" 2>/dev/null | tr -d '\r')
        _pfd_target=""
        case "$_pfd_obs" in
            target=*" "*) _pfd_target="${_pfd_obs%% *} "; _pfd_obs=${_pfd_obs#* } ;;
        esac
        case "$_pfd_obs" in
            *[!0-9]*) ;;
            ?*)
                read -r _pfd_up _pfd_rest < /proc/uptime 2>/dev/null || _pfd_up=""
                _pfd_up=${_pfd_up%%.*}
                _pfd_bid=$(tr -d ' \t\r\n' < /proc/sys/kernel/random/boot_id 2>/dev/null)
                if [ -n "$_pfd_up" ] && [ -n "$_pfd_bid" ]; then
                    printf '%s %s %s\n' "$_pfd_target$_pfd_obs" "$_pfd_up" "$_pfd_bid" > "$HNC_DIR/data/rollback.observing.tmp" 2>/dev/null \
                        && mv -f "$HNC_DIR/data/rollback.observing.tmp" "$HNC_DIR/data/rollback.observing" 2>/dev/null \
                        || rm -f "$HNC_DIR/data/rollback.observing.tmp" 2>/dev/null || true
                fi
                unset _pfd_up _pfd_rest _pfd_bid
                ;;
        esac
        unset _pfd_obs _pfd_target
    fi
fi
[ "$_HNC_RB" = 3 ] && echo "[HNC] rollback: version pinned, skip runtime sync (staying on .prev)" >> "$HNC_DIR/logs/boot.log"

# v5.33: 模块 → 运行目录的同步(bin/ webroot/ hnc_httpd + 原生二进制 chmod / chcon)只有
# bin/hnc_runtime_sync.sh 一份, service.sh 也调它。之前这里还拷从来不存在的 api/ 和不进
# 安装包的 test/。回滚钉住(rc=3)时仅核验并修复同版运行文件，不重发失败版。
if [ "$_HNC_RB" = 3 ]; then
    sh "$MODDIR/bin/hnc_runtime_sync.sh" perms "$MODDIR" "$HNC_DIR" >> "$HNC_DIR/logs/boot.log" 2>&1 || exit $?
else
    HNC_RB_DEFER_VERSION=1 sh "$MODDIR/bin/hnc_runtime_sync.sh" sync "$MODDIR" "$HNC_DIR" >> "$HNC_DIR/logs/boot.log" 2>&1 || exit $?
fi

# 初始化规则文件。首装也使用共享写锁；有恢复痕迹时禁止预写空设备列表。
if [ ! -f "$HNC_DIR/data/rules.json" ]; then
    HNC="$HNC_DIR" sh "$MODDIR/bin/hnc_json" init "$HNC_DIR/data/rules.json" >> "$HNC_DIR/logs/boot.log" 2>&1 || exit 74
fi
[ ! -L "$HNC_DIR/data/rules.json" ] && [ -f "$HNC_DIR/data/rules.json" ] || exit 74

# v5.33: 旧开关键 clsact_bpf_enabled(v5.9.7)一次性迁成 clsact_bpf_mode 后删除。之前
# httpd / offload guard / 设置页各自「缺 mode 时看旧键」, 切模式时还要同步写旧键。
if grep -q '"clsact_bpf_enabled"' "$HNC_DIR/data/rules.json" 2>/dev/null; then
    if ! grep -q '"clsact_bpf_mode"' "$HNC_DIR/data/rules.json" 2>/dev/null; then
        _cm=auto
        grep -q '"clsact_bpf_enabled"[[:space:]]*:[[:space:]]*true' "$HNC_DIR/data/rules.json" 2>/dev/null && _cm=on
        HNC="$HNC_DIR" sh "$MODDIR/bin/hnc_json" set-top "$HNC_DIR/data/rules.json" clsact_bpf_mode "$_cm" str 2>/dev/null
    fi
    grep -q '"clsact_bpf_mode"' "$HNC_DIR/data/rules.json" 2>/dev/null && \
        HNC="$HNC_DIR" sh "$MODDIR/bin/hnc_json" del-object-key "$HNC_DIR/data/rules.json" clsact_bpf_enabled 2>/dev/null
fi

# config.json 弃用 · 不再创建默认, 仅做单向迁移
_HNC_PFD_VER=$(sed -n '/^version=/{s/^version=//p;q;}' "$MODDIR/module.prop" 2>/dev/null | tr -d ' \t\r\n"')
echo "[HNC] === post-fs-data (${_HNC_PFD_VER:-unknown}) starting ===" >> "$HNC_DIR/logs/boot.log"

# 早阶预置 .hnc_mc 与白名单 applet 软链(解决 Android 11-13 + Magisk 开机缺 awk / base64 / strings / paste)
if ! command -v hnc_provision_fallback_tools >/dev/null 2>&1; then
    for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC_DIR/bin/hnc_env.sh"; do
        case "$_he" in /bin/hnc_env.sh) continue ;; esac
        if [ -f "$_he" ]; then . "$_he"; break; fi
    done
    unset _he
fi
if command -v hnc_provision_fallback_tools >/dev/null 2>&1; then
    hnc_provision_fallback_tools "$HNC_DIR" "$MODDIR" >> "$HNC_DIR/logs/boot.log" 2>&1 || true
fi

# 单向迁移: 老装机 config.json.auth_required → rules.json.auth_required
# (仅在 rules.json 没有 auth_required 字段时迁移, 避免覆盖用户在新版的设置)
if [ -f "$HNC_DIR/data/config.json" ] && [ -f "$HNC_DIR/data/rules.json" ]; then
    if ! grep -q '"auth_required"' "$HNC_DIR/data/rules.json" 2>/dev/null; then
        OLD_AUTH=$(grep -oE '"auth_required"[[:space:]]*:[[:space:]]*"?(true|false|True|TRUE|False|FALSE)"?' \
                   "$HNC_DIR/data/config.json" 2>/dev/null \
                   | grep -oE '(true|false|True|TRUE|False|FALSE)' | tr 'A-Z' 'a-z' | head -n 1)
        if [ -n "$OLD_AUTH" ]; then
            JSON_SET="$MODDIR/bin/json_set.sh"
            [ -f "$JSON_SET" ] || JSON_SET="$HNC_DIR/bin/json_set.sh"
            if HNC="$HNC_DIR" sh "$JSON_SET" top auth_required "$OLD_AUTH" >> "$HNC_DIR/logs/boot.log" 2>&1; then
                echo "[HNC] migrate OK: auth_required=$OLD_AUTH from config.json to rules.json" >> "$HNC_DIR/logs/boot.log"
            else
                rc=$?
                echo "[HNC] migrate FAILED rc=$rc (script=$JSON_SET, value=$OLD_AUTH)" >> "$HNC_DIR/logs/boot.log"
            fi
        fi
    fi
    if [ -d "$HNC_DIR/run" ]; then
        CFG_MTIME=$(stat -c %Y "$HNC_DIR/data/config.json" 2>/dev/null)
        LAST_MTIME=$(cat "$HNC_DIR/run/config_json_mtime" 2>/dev/null)
        if [ -n "$LAST_MTIME" ] && [ -n "$CFG_MTIME" ] && [ "$CFG_MTIME" != "$LAST_MTIME" ]; then
            echo "[HNC] WARN: config.json mtime changed during deprecation observation (was $LAST_MTIME, now $CFG_MTIME) — something is still writing it" >> "$HNC_DIR/logs/boot.log"
        fi
        [ -n "$CFG_MTIME" ] && echo "$CFG_MTIME" > "$HNC_DIR/run/config_json_mtime" 2>/dev/null
    fi
    if [ "$HNC_DIR/data/config.json" -nt "$HNC_DIR/data/rules.json" ] 2>/dev/null; then
        echo "[HNC] WARN: config.json was modified after rules.json — config.json is DEPRECATED and edits to it are IGNORED. Edit rules.json instead." >> "$HNC_DIR/logs/boot.log"
    fi
fi
chmod 600 "$HNC_DIR/data/rules.json" 2>/dev/null
[ -f "$HNC_DIR/data/config.json" ] && chmod 600 "$HNC_DIR/data/config.json"

# 自动备份用户数据 — 每天首次开机时备份 data/ 目录, 保留最近 7 天。
TODAY=$(date +%Y%m%d 2>/dev/null)
# post-fs-data 往往早于 NTP 对时 —— 时钟不可信时不建 .backup-<错日期>
if [ -n "$TODAY" ] && [ -f "$HNC_DIR/bin/hnc_clock.sh" ] && \
   ! HNC_DIR="$HNC_DIR" sh "$HNC_DIR/bin/hnc_clock.sh" sane 2>/dev/null; then
    echo "[HNC] backup: skipped, clock not trustworthy ($(date +%s 2>/dev/null))" >> "$HNC_DIR/logs/boot.log"
    TODAY=""
fi
# 旧目录无归属证据，一律保留。新目录先在同盘暂存并核对各文件，
# 只回收标记和文件名清单都吻合的完整备份。路径全程不做空白拆分。
_hnc_daily_backup() (
    LC_ALL=C
    export LC_ALL
    case "$TODAY" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;; *) exit 0 ;; esac
    _data="$HNC_DIR/data"
    _day=".backup-$TODAY"
    _manifest() (
        [ ! -L "$1" ] && [ -d "$1" ] && [ -f "$1/rules.json" ] || exit 1
        printf 'hnc-daily-v1 %s\n' "${1##*/}"
        for _item in "$1"/* "$1"/.[!.]* "$1"/..?*; do
            [ ! -L "$_item" ] || exit 1
            [ -e "$_item" ] || continue
            [ -f "$_item" ] || exit 1
            _name=${_item##*/}
            case "$_name" in
                .hnc-daily-v1) continue ;;
                .*|*[!a-zA-Z0-9_.-]*) exit 1 ;;
                *.json) printf '%s\n' "$_name" ;;
                *) exit 1 ;;
            esac
        done
    )
    _owned() {
        [ ! -L "$1" ] && [ ! -L "$1/.hnc-daily-v1" ] && [ -f "$1/.hnc-daily-v1" ] &&
            _list=$(_manifest "$1") && [ "$_list" = "$(cat "$1/.hnc-daily-v1")" ]
    }
    if [ ! -L "$_data/$_day" ] && [ ! -e "$_data/$_day" ]; then
        _temp=$(mktemp -d "$_data/.hnc-backup.XXXXXX") || exit 1
        trap 'rm -rf "$_temp"' EXIT
        mkdir -m 700 "$_temp/$_day" || exit 1
        for _src in "$_data"/*.json; do
            [ ! -L "$_src" ] && [ -f "$_src" ] &&
                cp "$_src" "$_temp/$_day/" && chmod 600 "$_temp/$_day/${_src##*/}" &&
                cmp -s "$_src" "$_temp/$_day/${_src##*/}" || exit 1
        done
        _manifest "$_temp/$_day" > "$_temp/$_day/.hnc-daily-v1" &&
            [ ! -e "$_data/$_day" ] && [ ! -L "$_data/$_day" ] &&
            mv "$_temp/$_day" "$_data/" && [ ! -e "$_temp/$_day" ] &&
            _owned "$_data/$_day" || exit 1
        echo "[HNC] backup: created $_day"
    fi
    _owned "$_data/$_day" || exit 0
    set --
    for _dir in "$_data"/.backup-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]; do
        if _owned "$_dir"; then set -- "$@" "$_dir"; fi
    done
    while [ "$#" -gt 7 ]; do
        if [ "$1" != "$_data/$_day" ] && _owned "$1" && rm -rf "$1"; then
            echo "[HNC] backup: pruned ${1##*/}"
        fi
        shift
    done
    exit 0
)
if ! _hnc_daily_backup >> "$HNC_DIR/logs/boot.log" 2>&1; then
    echo "[HNC] backup: incomplete, kept previous snapshots" >> "$HNC_DIR/logs/boot.log"
fi

if [ ! -f "$HNC_DIR/bin/portal_manager.sh" ]; then
    rm -f "$HNC_DIR/run/portal_pending.json" "$HNC_DIR/run/portal_sessions.json" 2>/dev/null
fi

# 日志轮转 — 启动时检查每个 .log 文件, >10MB 的三级轮转一次(防 mksh >2.14GB 32 位有符号溢出)
LOG_MAX_BYTES=10485760
for logf in "$HNC_DIR"/logs/*.log; do
    [ -f "$logf" ] || continue
    size=$(wc -c < "$logf" 2>/dev/null | tr -dc '0-9')
    while [ "${size#0}" != "$size" ]; do size=${size#0}; done
    if [ -n "$size" ] && { [ "${#size}" -gt "${#LOG_MAX_BYTES}" ] || { [ "${#size}" -eq "${#LOG_MAX_BYTES}" ] && [ "$size" -gt "$LOG_MAX_BYTES" ] 2>/dev/null; }; }; then
        [ -f "${logf}.2" ] && rm -f "${logf}.2"
        [ -f "${logf}.1" ] && mv "${logf}.1" "${logf}.2"
        [ -f "$logf" ] && mv "$logf" "${logf}.1"
        touch "$logf"
        echo "[HNC] logrotate: $logf rotated (was ${size} bytes, 3-level)" >> "$HNC_DIR/logs/boot.log"
    fi
done

echo "[HNC] post-fs-data (${_HNC_PFD_VER:-unknown}): initialization complete" >> "$HNC_DIR/logs/boot.log"
unset _HNC_PFD_VER
