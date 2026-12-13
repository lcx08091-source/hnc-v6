#!/system/bin/sh
# HNC hotfix18.6 WebUI JSON debug export wrapper
# Runs json_diag_bundle.sh and prints a small JSON response with the generated path.

set +e
umask 077
exec 2>/dev/null
HNC="${HNC:-${HNC_DIR:-/data/local/hnc}}"
for _he in "${MODDIR:-}/bin/hnc_env.sh" "$HNC/bin/hnc_env.sh" "${0%/*}/hnc_env.sh"; do
  case "$_he" in /bin/hnc_env.sh) continue ;; esac
  if [ -f "$_he" ]; then . "$_he"; break; fi
done
unset _he
BIN="$HNC/bin"
RUN="$HNC/run"
OUT_BASE="${HNC_JSON_DIAG_OUT:-/sdcard/Download}"
case "$OUT_BASE" in /*) ;; *) OUT_BASE="$PWD/$OUT_BASE" ;; esac
while [ "$OUT_BASE" != / ] && [ "${OUT_BASE%/}" != "$OUT_BASE" ]; do OUT_BASE="${OUT_BASE%/}"; done

# 只返回固定错误，底层工具的输出可能含日志或路径中的敏感信息。
fail() {
  printf '{"ok":false,"rc":%s,"path":"","output":"%s","error":"%s"}\n' "$1" "$2" "$2"
  exit "$1"
}
collector="$BIN/json_diag_bundle.sh"
[ -f "$collector" ] && [ ! -L "$collector" ] && [ -x "$collector" ] ||
  fail 1 "json_diag_bundle.sh missing"
# 升级中拒绝调用仍会覆盖同秒旧包的旧版脚本。
grep -qx '# HNC-JSON-DIAG-V1' "$collector" || fail 1 "Incompatible collector"
[ ! -L "$RUN" ] && mkdir -p "$RUN" || fail 1 "Cannot prepare export"
request="$(mktemp "$RUN/.json-export.XXXXXX")" || fail 1 "Cannot prepare export"
trap '[ -z "$request" ] || rm -f "$request"' EXIT
trap 'fail 1 "Export interrupted"' HUP INT TERM
id="$(date +%Y%m%d-%H%M%S || echo now)-${request##*.}"
name="hnc-json-debug-$id.tar.gz"
path="$OUT_BASE/$name"
[ ! -e "$path" ] && [ ! -L "$path" ] || fail 1 "Export name already exists"
receipt="$(HNC="$HNC" HNC_JSON_DIAG_OUT="$OUT_BASE" sh "$collector" --web "$id")" ||
  fail "$?" "Cannot create or verify archive"
[ -f "$path" ] && [ ! -L "$path" ] && [ -s "$path" ] &&
  identity="$(stat -c '%d:%i:%s' "$path")" && [ -n "$identity" ] &&
  [ "$receipt" = "HNC_JSON_DIAG=$name $identity" ] || fail 1 "Archive not confirmed"
escaped="$(printf '%s' "$path" | sed 's/\\/\\\\/g; s/"/\\"/g')" || fail 1 "Invalid archive path"

# 历史指针只记录已核验的包，不参与判断本次结果。
last="$RUN/json_diag_last.txt"
if [ ! -L "$last" ] && { [ ! -e "$last" ] || [ -f "$last" ]; } &&
   printf '%s\n' "$path" > "$request" && mv -f "$request" "$last"; then
  request=
fi
printf '{"ok":true,"rc":0,"path":"%s","output":"HNC JSON debug bundle created:  %s"}\n' "$escaped" "$escaped"
