#!/system/bin/sh
# HNC hotfix18.6 JSON health panel backend
# Read-only summary for WebUI/KSU. Does not modify live JSON.

set +e
HNC="${HNC:-${HNC_DIR:-/data/local/hnc}}"
BIN="$HNC/bin"
RUN="$HNC/run"
DATA="$HNC/data"
BACKUP_DIR="$DATA/.json_backups"
TS="$(date +%s 2>/dev/null || echo 0)"

json_escape() {
  # keep Android ash compatible; enough for short status strings/paths
  printf '%s' "$1" | tr '\r\n\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/ /g'
}

# 只使用本轮医生报告，二次读取可能碰到换代文件，也会漏掉顶层结构异常。
file_ok() {
  status=$(printf '%s\n' "$DOC_OUT" | awk -v name="${1##*/}" '$1==name && $2~/^status=/ { print substr($2,8); exit }')
  case "$status" in
    ok|missing) echo "$status" ;;
    invalid|empty|unreadable) echo bad ;;
    *) echo unknown ;;
  esac
}

DOC_RC=127
DOC_MSG="json_doctor.sh missing"
if [ -f "$BIN/json_doctor.sh" ] && [ -r "$BIN/json_doctor.sh" ]; then
  DOC_OUT="$(sh "$BIN/json_doctor.sh" status 2>&1)"
  DOC_RC=$?
  DOC_MSG="脚本检查文件可读性、JSON 语法和顶层对象。$DOC_OUT"
fi

OVERALL="ok"
[ "$DOC_RC" = "0" ] || OVERALL="warn"

RULES_STATUS="$(file_ok "$DATA/rules.json")"
NAMES_STATUS="$(file_ok "$DATA/device_names.json")"
TPL_STATUS="$(file_ok "$DATA/templates.json")"
TOK_STATUS="$(file_ok "$DATA/remote_tokens.json")"
DEV_STATUS="$(file_ok "$DATA/devices.json")"

for s in "$RULES_STATUS" "$NAMES_STATUS" "$TPL_STATUS" "$TOK_STATUS" "$DEV_STATUS"; do
  [ "$s" = bad ] && OVERALL="fail"
  [ "$s" = unknown ] && [ "$OVERALL" = ok ] && OVERALL="warn"
done
[ "$RULES_STATUS" = missing ] && [ "$OVERALL" = ok ] && OVERALL="warn"

BACKUP_COUNT=0
LATEST_BACKUP=""
if [ -L "$BACKUP_DIR" ] || { [ -e "$BACKUP_DIR" ] && { [ ! -d "$BACKUP_DIR" ] || [ ! -r "$BACKUP_DIR" ] || [ ! -x "$BACKUP_DIR" ]; }; }; then
  BACKUP_COUNT=null
  LATEST_BACKUP="无法读取备份目录"
  [ "$OVERALL" = ok ] && OVERALL=warn
elif [ -d "$BACKUP_DIR" ]; then
  for file in "$BACKUP_DIR"/*.bak; do
    [ -f "$file" ] && [ ! -L "$file" ] || continue
    case "$file" in *.bad.bak) continue ;; esac
    BACKUP_COUNT=$((BACKUP_COUNT+1))
    if [ -z "$LATEST_BACKUP" ] || [ "$file" -nt "$BACKUP_DIR/$LATEST_BACKUP" ]; then
      LATEST_BACKUP=${file##*/}
    fi
  done
fi

LAST_BUNDLE="$(ls -t /sdcard/Download/hnc-json-debug-*.tar.gz 2>/dev/null | head -1)"
HAS_TC_STATE=false
[ -f "$RUN/tc_state.json" ] && HAS_TC_STATE=true

# v5.9.3 · BUG-012 步骤2: tc_state 快照新鲜度。
# tc_state.json 是纯事件驱动快照(只有 tc_manager.sh 的命令分发会刷,
# 自身无心跳),稳态下几天不更新是设计而非故障。但此前这里只导出
# has_tc_state 一个布尔,消费端会把几天前的快照当成当前 tc 树状态。
# 现在额外导出 ts / age_s / fresh / note,note 里写明"陈旧≠tc 树有问题"。
# 刻意不改 has_tc_state 的语义(webroot/json-health.html 仍按它渲染),
# 也刻意不把陈旧算进 OVERALL —— 否则就是拿设计行为造假告警。
TC_STATE_MAX_AGE=900
TC_STATE_TS=0
TC_STATE_AGE=-1
TC_STATE_FRESH=false
TC_STATE_NOTE="tc_state.json 不存在,可运行 json_diag_bundle.sh 生成"
if [ "$HAS_TC_STATE" = true ]; then
  TC_STATE_TS="$(sed -n 's/.*"ts"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$RUN/tc_state.json" 2>/dev/null | head -1)"
  # ts 缺失时退回文件 mtime(老快照或被截断的文件)
  [ -n "$TC_STATE_TS" ] || TC_STATE_TS="$(stat -c %Y "$RUN/tc_state.json" 2>/dev/null)"
  case "$TC_STATE_TS" in ''|*[!0-9]*) TC_STATE_TS=0 ;; esac
  TC_NOW="$TS"
  case "$TC_NOW" in ''|*[!0-9]*) TC_NOW=0 ;; esac
  if [ "$TC_STATE_TS" -gt 0 ] && [ "$TC_NOW" -gt 0 ]; then
    TC_STATE_AGE=$((TC_NOW - TC_STATE_TS))
    [ "$TC_STATE_AGE" -lt 0 ] && TC_STATE_AGE=0
    if [ "$TC_STATE_AGE" -le "$TC_STATE_MAX_AGE" ]; then
      TC_STATE_FRESH=true
      TC_STATE_NOTE="快照新鲜(${TC_STATE_AGE}s 前刷新)"
    else
      TC_STATE_NOTE="快照陈旧(${TC_STATE_AGE}s 未刷新,阈值 ${TC_STATE_MAX_AGE}s);tc_state 是事件驱动无心跳,陈旧不代表 tc 树有问题,以 tc qdisc show 为准"
    fi
  else
    TC_STATE_NOTE="tc_state.json 无有效 ts,无法判定新鲜度"
  fi
fi

HAS_CAP=false
[ -f "$RUN/capabilities.json" ] && HAS_CAP=true



STATS_DIAG_RAW=""
STATS_DIAG_PRESENT=false
if [ -x "$BIN/stats_diag.sh" ]; then
  STATS_DIAG_PRESENT=true
  STATS_DIAG_RAW="$(sh "$BIN/stats_diag.sh" json 2>/dev/null)"
fi

STATS_IDENTITY_RAW=""
STATS_IDENTITY_PRESENT=false
if [ -x "$BIN/stats_identity_diag.sh" ]; then
  STATS_IDENTITY_PRESENT=true
  STATS_IDENTITY_RAW="$(sh "$BIN/stats_identity_diag.sh" json 2>/dev/null)"
fi

STATS_RETENTION_RAW=""
STATS_RETENTION_PRESENT=false
if [ -x "$BIN/stats_retention_diag.sh" ]; then
  STATS_RETENTION_PRESENT=true
  STATS_RETENTION_RAW="$(sh "$BIN/stats_retention_diag.sh" json 2>/dev/null)"
fi
STATS_HEALTH_RAW=""
STATS_HEALTH_PRESENT=false
if [ -x "$BIN/stats_health_summary.sh" ]; then
  STATS_HEALTH_PRESENT=true
  STATS_HEALTH_RAW="$(sh "$BIN/stats_health_summary.sh" json 2>/dev/null)"
  case "$STATS_HEALTH_RAW" in
    *'"status":"fail"'*) OVERALL="fail" ;;
    *'"status":"warn"'*) [ "$OVERALL" = ok ] && OVERALL="warn" ;;
  esac
fi


_JHP_ROOT=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." 2>/dev/null && pwd -P)
BACKEND_VER=""
BACKEND_VC=""
for _mp in "${_JHP_ROOT:+$_JHP_ROOT/module.prop}" "$HNC/module.prop" "/data/adb/modules/hotspot_net_ctl/module.prop" "/data/adb/modules/hotspot_network_control/module.prop"; do
  [ -n "$_mp" ] && [ -f "$_mp" ] || continue
  [ -n "$BACKEND_VER" ] || BACKEND_VER="$(sed -n '/^version=/{s/^version=//p;q;}' "$_mp" 2>/dev/null | tr -d ' \t\r\n"')"
  [ -n "$BACKEND_VC" ] || BACKEND_VC="$(sed -n '/^versionCode=/{s/^versionCode=//p;q;}' "$_mp" 2>/dev/null | tr -d ' \t\r\n"')"
done

cat <<JSON
{
  "ok": true,
  "backend_version": "$(json_escape "$BACKEND_VER")",
  "backend_version_code": "$(json_escape "$BACKEND_VC")",
  "timestamp": $TS,
  "overall": "$(json_escape "$OVERALL")",
  "json_doctor_rc": "$DOC_RC",
  "json_doctor_message": "$(json_escape "$DOC_MSG")",
  "files": {
    "rules.json": "$(json_escape "$RULES_STATUS")",
    "device_names.json": "$(json_escape "$NAMES_STATUS")",
    "templates.json": "$(json_escape "$TPL_STATUS")",
    "remote_tokens.json": "$(json_escape "$TOK_STATUS")",
    "devices.json": "$(json_escape "$DEV_STATUS")"
  },
  "backup_count": $BACKUP_COUNT,
  "latest_backup": "$(json_escape "$LATEST_BACKUP")",
  "last_bundle": "$(json_escape "$LAST_BUNDLE")",
  "has_tc_state": $HAS_TC_STATE,
  "tc_state": {
    "present": $HAS_TC_STATE,
    "ts": $TC_STATE_TS,
    "age_s": $TC_STATE_AGE,
    "max_age_s": $TC_STATE_MAX_AGE,
    "fresh": $TC_STATE_FRESH,
    "note": "$(json_escape "$TC_STATE_NOTE")"
  },
  "has_capabilities": $HAS_CAP,
  "stats": {
    "has_diag_helper": $STATS_DIAG_PRESENT,
    "status_raw": "$(json_escape "$STATS_DIAG_RAW")",
    "has_identity_diag_helper": $STATS_IDENTITY_PRESENT,
    "identity_raw": "$(json_escape "$STATS_IDENTITY_RAW")",
    "has_retention_diag_helper": $STATS_RETENTION_PRESENT,
    "retention_raw": "$(json_escape "$STATS_RETENTION_RAW")",
    "has_health_summary_helper": $STATS_HEALTH_PRESENT,
    "health_summary_raw": "$(json_escape "$STATS_HEALTH_RAW")"
  },
  "paths": {
    "json_health_json": "$(json_escape "$RUN/json_health.json")",
    "json_health_txt": "$(json_escape "$RUN/json_health.txt")",
    "backup_dir": "$(json_escape "$BACKUP_DIR")"
  }
}
JSON
