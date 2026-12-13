#!/system/bin/sh
# HNC-JSON-DIAG-V1
# HNC JSON/debug bundle collector
# Collects JSON health status, backup inventory, guard results, and TC snapshot
# without modifying live JSON files. Safe to run from Termux/root:
#   su -c 'sh /data/local/hnc/bin/json_diag_bundle.sh'

[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
set +e
umask 077

HNC="${HNC:-${HNC_DIR:-/data/local/hnc}}"
if [ -z "$MODDIR" ]; then [ -d /data/adb/modules/hotspot_net_ctl ] && MODDIR=/data/adb/modules/hotspot_net_ctl || MODDIR=/data/adb/modules/hotspot_network_control; fi
BIN="$HNC/bin"
RUN="$HNC/run"
DATA="$HNC/data"
LOGS="$HNC/logs"
TS="$(date +%Y%m%d-%H%M%S 2>/dev/null || echo now)"
OUT_BASE="${HNC_JSON_DIAG_OUT:-/sdcard/Download}"
# 明文只在 HNC 私有目录暂存。下载目录仅接收本次唯一的压缩文件。
fail() { printf '%s\n' "$1" >&2; exit "${2:-1}"; }
json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/ /g'
}
case "$OUT_BASE" in /*) ;; *) OUT_BASE="$PWD/$OUT_BASE" ;; esac
while [ "$OUT_BASE" != / ] && [ "${OUT_BASE%/}" != "$OUT_BASE" ]; do OUT_BASE="${OUT_BASE%/}"; done
for value in "$OUT_BASE" "$HNC" "$MODDIR"; do
  [ "$(printf '%s' "$value" | LC_ALL=C tr -d '[:cntrl:]')" = "$value" ] || fail "Invalid path"
done
[ -d "$HNC" ] && [ ! -L "$HNC" ] || fail "Invalid HNC directory"
[ ! -L "$OUT_BASE" ] && mkdir -p "$OUT_BASE" 2>/dev/null || fail "Cannot create export directory"
stat -c '%d:%i' "$OUT_BASE" >/dev/null || fail "Cannot identify export directory"
WORK="$(mktemp -d "$HNC/.json-diag.XXXXXX")" || fail "Cannot create private workspace"
PART_ID=
cleanup() {
  if [ -n "$PART_ID" ] && [ ! -L "$PART" ] && [ "$(stat -c '%d:%i' "$PART" 2>/dev/null)" = "$PART_ID" ]; then
    rm -f "$PART"
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Web 由调用方传入一次性名称，CLI 也保留原文件名前缀和两行回执。
ID="$TS-${WORK##*.}"
if [ "$1" = "--web" ]; then ID="$2"; fi
case "$ID" in ''|*[!a-zA-Z0-9-]*) fail "Invalid export ID" ;; esac
NAME="hnc-json-debug-$ID"
OUT="$WORK/$NAME"
CMD="$OUT/cmd"
ARCHIVE="$OUT_BASE/$NAME.tar.gz"
PART="$OUT_BASE/.$NAME.part"
[ ! -e "$ARCHIVE" ] && [ ! -L "$ARCHIVE" ] || fail "Export name already exists"
mkdir -p "$CMD" || fail "Cannot create private workspace"

log() { echo "$*" | tee -a "$OUT/collect.log" >/dev/null; }
copy_if_exists() {
  src="$1"; dst="$2"
  [ -f "$src" ] && [ ! -L "$src" ] || return 0
  mkdir -p "$(dirname "$dst")" 2>/dev/null
  cp "$src" "$dst" 2>/dev/null
}
run_cmd() {
  name="$1"; shift
  log "### $name"
  log "# $*"
  "$@" > "$CMD/$name.txt" 2>&1
  rc=$?
  echo "$rc" > "$CMD/$name.rc"
  return "$rc"
}

_JDB_ROOT=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." 2>/dev/null && pwd -P)
_JDB_VER=""
_JDB_PROP=""
for _mp in "$MODDIR/module.prop" "$HNC/module.prop" "${_JDB_ROOT:+$_JDB_ROOT/module.prop}"; do
  [ -n "$_mp" ] && [ -f "$_mp" ] || continue
  _JDB_PROP="$_mp"
  _JDB_VER=$(sed -n '/^version=/{s/^version=//p;q;}' "$_mp" 2>/dev/null | tr -d ' \t\r\n"')
  [ -n "$_JDB_VER" ] && break
done

# Basic environment metadata
{
  echo "HNC ${_JDB_VER:+$_JDB_VER }JSON debug bundle"
  echo "timestamp=$TS"
  echo "HNC=$HNC"
  echo "MODDIR=$MODDIR"
  echo "id=$(id 2>/dev/null)"
  [ -n "$_JDB_PROP" ] && grep -E '^(version|versionCode|description)=' "$_JDB_PROP"
} > "$OUT/summary.txt"

# JSON doctor/guard status. status/list are read-only.
if [ -x "$BIN/json_doctor.sh" ]; then
  run_cmd json_doctor_status sh "$BIN/json_doctor.sh" status
  run_cmd json_doctor_list sh "$BIN/json_doctor.sh" list
else
  echo "missing json_doctor.sh" > "$CMD/json_doctor_status.txt"
  echo 127 > "$CMD/json_doctor_status.rc"
fi

if [ -x "$BIN/json_guard.sh" ]; then
  for f in rules.json device_names.json templates.json remote_tokens.json devices.json; do
    [ -f "$DATA/$f" ] && [ ! -L "$DATA/$f" ] || continue
    safe="$(echo "$f" | tr '/.' '__')"
    run_cmd "json_guard_$safe" sh "$BIN/json_guard.sh" "$DATA/$f"
  done
else
  echo "missing json_guard.sh" > "$CMD/json_guard_missing.txt"
fi


# hnc_json (shell) version — v5.26 起只有 shell 实现。
if [ -x "$BIN/hnc_json" ]; then
  run_cmd hnc_json_version sh "$BIN/hnc_json" version
fi

# Stats diagnostics are read-only and collected before the v5.2 stats overhaul.
# Do not copy full raw/daily files into the bundle by default; they may become large.
if [ -x "$BIN/stats_diag.sh" ]; then
  run_cmd stats_diag_json sh "$BIN/stats_diag.sh" json
  run_cmd stats_diag_text sh "$BIN/stats_diag.sh" text
fi
if [ -x "$BIN/stats_identity_diag.sh" ]; then
  run_cmd stats_identity_diag_json sh "$BIN/stats_identity_diag.sh" json
  run_cmd stats_identity_diag_text sh "$BIN/stats_identity_diag.sh" text
fi
if [ -x "$BIN/stats_retention_diag.sh" ]; then
  run_cmd stats_retention_diag_json sh "$BIN/stats_retention_diag.sh" json
  run_cmd stats_retention_diag_text sh "$BIN/stats_retention_diag.sh" text
fi
if [ -x "$BIN/stats_health_summary.sh" ]; then
  run_cmd stats_health_summary_json sh "$BIN/stats_health_summary.sh" json
  run_cmd stats_health_summary_text sh "$BIN/stats_health_summary.sh" text
fi
mkdir -p "$OUT/stats_tail" 2>/dev/null
[ -f "$DATA/stats_raw.jsonl" ] && [ ! -L "$DATA/stats_raw.jsonl" ] && tail -n 200 "$DATA/stats_raw.jsonl" > "$OUT/stats_tail/stats_raw.tail.jsonl" 2>/dev/null
[ -f "$DATA/stats_daily.jsonl" ] && [ ! -L "$DATA/stats_daily.jsonl" ] && tail -n 200 "$DATA/stats_daily.jsonl" > "$OUT/stats_tail/stats_daily.tail.jsonl" 2>/dev/null
copy_if_exists "$RUN/stats_last_date" "$OUT/run/stats_last_date"
copy_if_exists "$RUN/stats_health_summary.json" "$OUT/run/stats_health_summary.json"
copy_if_exists "$RUN/stats_health_summary.txt" "$OUT/run/stats_health_summary.txt"

# Generate TC snapshot if helper exists; do not fail bundle if it is absent.
if [ -x "$BIN/tc_state_snapshot.sh" ]; then
  run_cmd tc_state_snapshot sh "$BIN/tc_state_snapshot.sh"
fi

# Copy generated health/snapshot artifacts.
copy_if_exists "$RUN/json_health.json" "$OUT/run/json_health.json"
copy_if_exists "$RUN/json_health.txt" "$OUT/run/json_health.txt"
copy_if_exists "$RUN/tc_state.json" "$OUT/run/tc_state.json"
for f in "$RUN"/tc_state.*.txt "$RUN"/capabilities*.json "$RUN"/capabilities*.log; do
  [ -e "$f" ] && copy_if_exists "$f" "$OUT/run/$(basename "$f")"
done

redact_stream() {
  sed -E \
    -e 's/("([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Pp][Ii][Nn]|[Pp][Ss][Kk]|hotspot_pass)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"/\1"<redacted>"/g' \
    -e 's/(([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Pp][Ii][Nn]|[Pp][Ss][Kk]|hotspot_pass)[[:space:]]*=[[:space:]]*)[^[:space:]]+/\1<redacted>/g' \
    -e 's/(X-HNC-Local-Admin:[[:space:]]*)[^[:space:]]+/\1<redacted>/g'
}

copy_redacted_json() {
  src="$1"; dst="$2"
  [ -f "$src" ] && [ ! -L "$src" ] || return 0
  mkdir -p "$(dirname "$dst")" 2>/dev/null
  redact_stream < "$src" > "$dst" 2>/dev/null
}

# Backup inventory and small latest backup samples for recovery debugging.
BACKUP_DIR="$DATA/.json_backups"
if [ -d "$BACKUP_DIR" ] && [ ! -L "$BACKUP_DIR" ]; then
  ls -la "$BACKUP_DIR" > "$OUT/json_backups.list.txt" 2>&1
  # Copy only newest non-credential backups, redacted and capped, so secrets never leak to /sdcard/Download.
  mkdir -p "$OUT/json_backups_latest" 2>/dev/null
  _bc=0
  ls -t "$BACKUP_DIR" 2>/dev/null | while IFS= read -r bf; do
    [ -n "$bf" ] || continue
    case "$bf" in
      remote_tokens.json*|tokens.json*) continue ;;
    esac
    [ -f "$BACKUP_DIR/$bf" ] || continue
    copy_redacted_json "$BACKUP_DIR/$bf" "$OUT/json_backups_latest/$bf"
    _bc=$(( _bc + 1 ))
    [ "$_bc" -ge 20 ] && break
  done
else
  echo "no backup dir: $BACKUP_DIR" > "$OUT/json_backups.list.txt"
fi

# Copy live JSON files for parse debugging. These may contain local IP/MAC/device names;
# HNC debug bundles already include operational metadata, so keep this explicit.
mkdir -p "$OUT/live_json" 2>/dev/null
# SEC: 脱敏 rules.json 中的热点密码(含转义引号), 且绝不明文导出 remote_tokens.json 凭据到 /sdcard/Download
for f in rules.json device_names.json templates.json devices.json; do
  if [ -f "$DATA/$f" ]; then
    copy_redacted_json "$DATA/$f" "$OUT/live_json/$f"
  fi
done

# Recent logs: limited tail only (redacted to prevent credential/hotspot_pass leaks).
mkdir -p "$OUT/log_tail" 2>/dev/null
for lf in "$LOGS"/*.log; do
  [ -f "$lf" ] && [ ! -L "$lf" ] || continue
  bn="$(basename "$lf")"
  tail -n 300 "$lf" 2>/dev/null | redact_stream > "$OUT/log_tail/$bn.tail.txt" 2>/dev/null
done

# Produce machine-readable manifest.
{
  echo "{"
  echo "  \"ok\": true,"
  echo "  \"timestamp\": \"$TS\","
  printf '  "hnc": "%s",\n' "$(json_escape "$HNC")"
  printf '  "moddir": "%s",\n' "$(json_escape "$MODDIR")"
  echo "  \"has_json_doctor\": $([ -x "$BIN/json_doctor.sh" ] && echo true || echo false),"
  echo "  \"has_json_guard\": $([ -x "$BIN/json_guard.sh" ] && echo true || echo false),"
  echo "  \"has_tc_snapshot\": $([ -x "$BIN/tc_state_snapshot.sh" ] && echo true || echo false),"
  echo "  \"has_hnc_json\": $([ -x "$BIN/hnc_json" ] && echo true || echo false),"
  echo "  \"has_stats_diag\": $([ -x "$BIN/stats_diag.sh" ] && echo true || echo false),"
  echo "  \"has_stats_identity_diag\": $([ -x "$BIN/stats_identity_diag.sh" ] && echo true || echo false),"
  echo "  \"has_stats_retention_diag\": $([ -x "$BIN/stats_retention_diag.sh" ] && echo true || echo false),"
  echo "  \"has_stats_health_summary\": $([ -x "$BIN/stats_health_summary.sh" ] && echo true || echo false)"
  echo "}"
} > "$OUT/manifest.json"

[ -s "$OUT/summary.txt" ] && [ -s "$OUT/manifest.json" ] || fail "Incomplete diagnostics"

# 以 noclobber 独占创建，tar 只写已打开的描述符。冲突或中断不删旧包。
[ ! -e "$PART" ] && [ ! -L "$PART" ] || fail "Export name already exists"
set -C
exec 5>"$PART"
set +C
PART_ID="$(stat -c '%d:%i' "$PART")" || fail "Cannot identify output"
[ -n "$PART_ID" ] && [ -f "$PART" ] && [ ! -L "$PART" ] || fail "Invalid output"
(cd "$WORK" && tar -czf - "$NAME" >&5) || fail "Cannot create archive" "$?"
exec 5>&-
[ -f "$PART" ] && [ ! -L "$PART" ] && [ -s "$PART" ] &&
  snapshot="$(stat -c '%d:%i:%s' "$PART")" && [ "${snapshot%:*}" = "$PART_ID" ] ||
  fail "Missing archive"
listed="$(tar -tzf "$PART" "$NAME/manifest.json")" && [ "$listed" = "$NAME/manifest.json" ] ||
  fail "Cannot verify archive"
# mv -n 遇到同名文件可能返回 0，必须同时核对暂存文件消失、目标身份不变。
[ ! -e "$ARCHIVE" ] && [ ! -L "$ARCHIVE" ] && mv -n "$PART" "$ARCHIVE" &&
  [ ! -e "$PART" ] && [ ! -L "$PART" ] && [ -f "$ARCHIVE" ] && [ ! -L "$ARCHIVE" ] &&
  [ -s "$ARCHIVE" ] && [ "$(stat -c '%d:%i:%s' "$ARCHIVE")" = "$snapshot" ] ||
  fail "Cannot publish archive"
if [ "$1" = "--web" ]; then
  printf 'HNC_JSON_DIAG=%s.tar.gz %s\n' "$NAME" "$snapshot"
else
  printf 'HNC JSON debug bundle created:\n  %s\n' "$ARCHIVE"
fi
