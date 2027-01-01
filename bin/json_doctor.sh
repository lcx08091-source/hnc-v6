#!/system/bin/sh
# json_doctor.sh - hotfix18.4 JSON health report and backup restore helper
# Usage:
#   json_doctor.sh status              # default, write run/json_health.json + text report
#   json_doctor.sh list                # list JSON backups
#   json_doctor.sh restore <file>      # restore latest valid backup for file basename
#   json_doctor.sh repair              # restore invalid managed JSON files from latest valid backup
#   json_doctor.sh repair <file>=<backup> ...
#   json_doctor.sh repair --checked <file>=<backup> <current_sha256|missing> <backup_sha256> ...
#
# This script is intentionally dependency-light for Android shell. It uses
# bin/json_guard.sh when available, and never modifies live files in status/list mode.

set +e

HNC="${HNC:-${HNC_DIR:-/data/local/hnc}}"
if [ -z "$MODDIR" ]; then [ -d /data/adb/modules/hotspot_net_ctl ] && MODDIR=/data/adb/modules/hotspot_net_ctl || MODDIR=/data/adb/modules/hotspot_network_control; fi
DATA_DIR=${DATA_DIR:-$HNC/data}
RUN_DIR=${RUN_DIR:-$HNC/run}
BACKUP_DIR=${JSON_BACKUP_DIR:-$DATA_DIR/.json_backups}
SCRIPT_DIR=${0%/*}
GUARD=${JSON_GUARD:-$SCRIPT_DIR/json_guard.sh}
HNC_JSON=${HNC_JSON:-$SCRIPT_DIR/hnc_json}
export HNC
REPORT_JSON=$RUN_DIR/json_health.json
REPORT_TXT=$RUN_DIR/json_health.txt
LOCKDIR=$HNC/run/json_doctor.lock

MANAGED_FILES="rules.json device_names.json templates.json remote_tokens.json tokens.json devices.json"
RESTORE_FILES="rules.json device_names.json templates.json remote_tokens.json"
# v5.11: 只有 rules.json 必须存在。templates.json(没建过模板)、remote_tokens.json
# (没配对过)、tokens.json(历史文件名, 新装机永远没有)不存在是常态; 旧逻辑把
# "missing" 也计入 bad, 于是 status 在几乎所有机器上恒为 degraded(rc=1, diag.sh 恒报
# JSON 健康告警), repair 也恒以 failed>0 退出。缺失的可选文件现在只报告不计坏。
REQUIRED_FILES="rules.json"
is_required() {
    case " $REQUIRED_FILES " in *" $1 "*) return 0 ;; esac
    return 1
}

mkdir -p "$RUN_DIR" "$DATA_DIR" 2>/dev/null || true

json_escape() {
    # read stdin, emit JSON string content without outer quotes
    awk 'BEGIN{ORS=""}{for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="\\")printf "\\\\"; else if(c=="\"")printf "\\\""; else if(c=="\t")printf "\\t"; else printf "%s", c} if(NR>0) printf "\\n"}' | sed 's/\\n$//'
}

now_ts() { date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null || date 2>/dev/null || echo unknown; }

validate_json() {
    f="$1"
    [ ! -L "$f" ] || return 4
    [ -e "$f" ] || return 2
    [ -f "$f" ] && [ -r "$f" ] || return 4
    [ -s "$f" ] || return 3
    # 受管配置的顶层必须是对象。null 和数组虽符合 JSON 语法，业务读取器无法使用。
    awk '/[^[:space:]]/ { found=($0 ~ /^[[:space:]]*[{]/); exit } END { exit !found }' "$f" >/dev/null 2>&1 || return 1
    [ -f "$GUARD" ] && [ -r "$GUARD" ] || return 5
    sh "$GUARD" "$f" >/dev/null 2>&1
    case "$?" in
        0) return 0 ;;
        1) return 1 ;;
        *) return 5 ;;
    esac
}

status_word() {
    case "$1" in
        0) echo ok ;;
        2) echo missing ;;
        3) echo empty ;;
        4) echo unreadable ;;
        5) echo unchecked ;;
        *) echo invalid ;;
    esac
}

can_restore() {
    for managed in $RESTORE_FILES; do
        [ "$1" = "$managed" ] && return 0
    done
    return 1
}

valid_backup() {
    [ ! -L "$BACKUP_DIR" ] && [ -f "$1" ] && [ ! -L "$1" ] || return 1
    case "$1" in *.bad.bak) return 1 ;; esac
    validate_json "$1"
}

latest_valid_backup() {
    base="$1"
    [ -d "$BACKUP_DIR" ] && [ ! -L "$BACKUP_DIR" ] || return 1
    for bak in $(ls -1t "$BACKUP_DIR/$base".*.bak 2>/dev/null); do
        valid_backup "$bak" && { echo "$bak"; return 0; }
    done
    return 1
}

restore_one() {
    base="$1"
    can_restore "$base" || { echo "json_doctor: refusing restore for unmanaged file: $base" >&2; return 2; }
    if [ -n "$2" ]; then
        case "$2" in
            */*) return 2 ;;
            "$base".*.bak) bak="$BACKUP_DIR/$2" ;;
            *) return 2 ;;
        esac
        valid_backup "$bak" || return 1
    else
        bak=$(latest_valid_backup "$base") || { echo "json_doctor: no valid backup found for $base" >&2; return 1; }
    fi
    target="$DATA_DIR/$base"
    # v5.33: 交给 hnc_json replace —— 持 run/json.lock(与所有 JSON 写者同一把, 不会被
    # 并发写覆盖 / 覆盖掉刚写入的更新)、先备份现有文件(坏的也备份)、原子替换。之前这里
    # 自己实现了一份 json.lock 协议 + 自己备份 + cp/mv。
    if [ -n "$3" ]; then
        expected="$4"
        if [ -z "$expected" ]; then
            expected=$(sha256sum < "$bak") || return 1
            expected=${expected%% *}
            valid_backup "$bak" || return 1
        fi
        sh "$HNC_JSON" replace "$target" "$3" "$expected" < "$bak" || return 1
    else
        sh "$HNC_JSON" replace "$target" < "$bak" || return 1
    fi
    validate_json "$target"
    rc=$?
    [ "$rc" = "0" ] || { echo "json_doctor: restored file still invalid: $base" >&2; return 1; }
    echo "restored $base from $bak"
    return 0
}

write_reports() {
    for report in "$REPORT_JSON" "$REPORT_TXT"; do
        if [ -L "$report" ] || { [ -e "$report" ] && [ ! -f "$report" ]; }; then
            echo "json_doctor: 报告路径不可用 $report" >&2
            return 1
        fi
    done
    tmpj="$REPORT_JSON.tmp.$$"
    tmpt="$REPORT_TXT.tmp.$$"
    bad=0
    checked=0
    ts=$(now_ts)

    {
        echo "HNC JSON health report"
        echo "time=$ts"
        echo "data_dir=$DATA_DIR"
        echo "backup_dir=$BACKUP_DIR"
        echo "guard=$GUARD"
        echo
    } > "$tmpt"

    {
        echo "{"
        echo "  \"ok\": true,"
        echo "  \"time\": \"$(printf '%s' "$ts" | json_escape)\","
        echo "  \"data_dir\": \"$(printf '%s' "$DATA_DIR" | json_escape)\","
        echo "  \"backup_dir\": \"$(printf '%s' "$BACKUP_DIR" | json_escape)\","
        echo "  \"files\": ["
    } > "$tmpj"

    first=1
    for base in $MANAGED_FILES; do
        f="$DATA_DIR/$base"
        validate_json "$f"
        rc=$?
        st=$(status_word "$rc")
        if [ "$rc" != "0" ]; then
            { [ "$rc" = "2" ] && ! is_required "$base"; } || bad=$((bad + 1))
        fi
        checked=$((checked + 1))
        size=0; mtime=""
        if [ "$rc" != 4 ] && [ -f "$f" ]; then
            size=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
            mtime=$(ls -l "$f" 2>/dev/null | awk '{print $6" "$7" "$8}')
        fi
        bak=$(latest_valid_backup "$base" 2>/dev/null)
        [ -n "$bak" ] || bak=""
        echo "$base status=$st size=$size mtime=$mtime backup=$bak" >> "$tmpt"
        [ "$first" = "1" ] || echo "    ," >> "$tmpj"
        first=0
        {
            echo "    {"
            echo "      \"name\": \"$(printf '%s' "$base" | json_escape)\","
            echo "      \"status\": \"$st\","
            echo "      \"size\": ${size:-0},"
            echo "      \"mtime\": \"$(printf '%s' "$mtime" | json_escape)\","
            echo "      \"latest_valid_backup\": \"$(printf '%s' "$bak" | json_escape)\""
            echo "    }"
        } >> "$tmpj"
    done

    {
        echo
        echo "checked=$checked"
        echo "bad=$bad"
        [ "$bad" -eq 0 ] && echo "summary=ok" || echo "summary=degraded"
    } >> "$tmpt"

    {
        echo "  ],"
        echo "  \"checked\": $checked,"
        echo "  \"bad\": $bad,"
        if [ "$bad" -eq 0 ]; then echo "  \"summary\": \"ok\""; else echo "  \"summary\": \"degraded\""; fi
        echo "}"
    } >> "$tmpj"

    # 输出本轮检查结果，不能在写入失败或并发巡检时读回另一份报告。
    if ! cat "$tmpt" || ! chmod 600 "$tmpj" "$tmpt" || ! mv "$tmpj" "$REPORT_JSON" || ! mv "$tmpt" "$REPORT_TXT"; then
        rm -f "$tmpj" "$tmpt"
        return 1
    fi
    [ "$bad" -eq 0 ]
}

list_backups() {
    [ -d "$BACKUP_DIR" ] || { echo "no backup dir: $BACKUP_DIR"; return 0; }
    ls -lh "$BACKUP_DIR"/*.bak 2>/dev/null || echo "no backups"
}

repair_all() {
    repaired=0; failed=0
    # 体检只传本次确认可恢复的目标。保留无参数命令行的全量检查。
    [ "$#" -gt 0 ] || set -- $RESTORE_FILES
    checked_sources=0
    if [ "$1" = --checked ]; then
        checked_sources=1; shift
        [ "$#" -gt 0 ] && [ $(( $# % 3 )) -eq 0 ] || return 2
    fi
    while [ "$#" -gt 0 ]; do
        requested=$1; shift
        base=${requested%%=*}
        can_restore "$base" || return 2
        selected=""
        case "$requested" in
            *=*) selected=${requested#*=}; [ -n "$selected" ] || return 2 ;;
        esac
        f="$DATA_DIR/$base"
        if [ "$checked_sources" = 1 ]; then
            # 体检使用各业务读取器判定损坏，交给唯一写者在锁内比对两份内容。
            [ -n "$selected" ] && [ -n "$1" ] && [ -n "$2" ] || return 2
            current=$1; source_sum=$2; shift 2
        else
            current=missing; source_sum=""
            if [ -e "$f" ] || [ -L "$f" ]; then
                if [ -L "$f" ] || [ ! -f "$f" ] || ! current=$(sha256sum < "$f"); then
                    failed=$((failed+1)); continue
                fi
                current=${current%% *}
            fi
            validate_json "$f"
            rc=$?
            [ "$rc" = 0 ] && continue
            [ "$rc" = 2 ] && ! is_required "$base" && continue
            if [ "$rc" = 4 ] || [ "$rc" = 5 ]; then failed=$((failed+1)); continue; fi
            echo "json_doctor: $base is $(status_word "$rc"), attempting restore" >&2
        fi
        restore_one "$base" "$selected" "$current" "$source_sum"
        r=$?
        if [ "$r" = "0" ]; then repaired=$((repaired+1)); else failed=$((failed+1)); fi
    done
    write_reports >/dev/null 2>&1 || true
    echo "repair complete: repaired=$repaired failed=$failed"
    [ "$failed" -eq 0 ]
}

acquire_lock() {
    mkdir -p "$HNC/run" 2>/dev/null || true
    if mkdir "$LOCKDIR" 2>/dev/null; then
        echo $$ > "$LOCKDIR/pid" 2>/dev/null || true
        return 0
    fi
    oldpid=$(cat "$LOCKDIR/pid" 2>/dev/null)
    if [ -n "$oldpid" ] && ! kill -0 "$oldpid" 2>/dev/null; then
        rm -rf "$LOCKDIR" 2>/dev/null
        mkdir "$LOCKDIR" 2>/dev/null && { echo $$ > "$LOCKDIR/pid" 2>/dev/null; return 0; }
    fi
    echo "json_doctor: busy" >&2
    return 1
}

release_lock() { rm -rf "$LOCKDIR" 2>/dev/null || true; }

release_all_locks() { release_lock; }
# json_doctor.lock 只让 doctor 之间互斥(两个 repair 同时跑); 写文件时的 run/json.lock
# 由 hnc_json replace 拿。
lock_for_write() {
    acquire_lock || return 1
    trap 'release_all_locks' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

CMD=${1:-status}
case "$CMD" in
    status|check)
        write_reports
        ;;
    list|backups)
        list_backups
        ;;
    restore)
        # 放锁统一交给 lock_for_write 设的 EXIT trap(只放一次, 不会误删别人随后拿到的锁)
        lock_for_write || exit 1
        restore_one "$2"
        exit $?
        ;;
    repair)
        lock_for_write || exit 1
        shift
        repair_all "$@"
        exit $?
        ;;
    *)
        echo "Usage: $0 [status|list|restore <file>|repair]" >&2
        exit 2
        ;;
esac
