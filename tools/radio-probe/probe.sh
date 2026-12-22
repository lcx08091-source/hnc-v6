#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# HNC Radio 6.4 standalone diagnostic. Use the generated file, not this template.
set +x
set +v
set +e
set +a
set +u
set -f
umask 077
exec 2>/dev/null
unset ENV BASH_ENV LD_PRELOAD CLASSPATH CDPATH
export PATH=/system/bin LC_ALL=C
IFS=' '
say() { printf '%s\n' "$1"; }
stop() { say "$1"; exit 2; }
case "$#:$1" in
  0:) ;;
  1:--help) say '直接运行一次即可。建议机主解锁、无通话、不换卡。无需安装模块或开启定位。';exit 0 ;;
  *) stop '参数无效。旧版试切请用原版脚本恢复。' ;;
esac
say '== HNC 蜂窝核对 V6.4 · 只读 =='
say '不查询手机号、IMEI、IMSI，不请求小区、定位或扫网。不切网、不锁频、不上传。'
[ "$(id -u)" = 0 ] || stop '请在本机用 Root 终端运行。'
command -v timeout >/dev/null 2>&1 || stop '缺少 timeout，停止。'
api=$(timeout 3 getprop ro.build.version.sdk) || stop '无法核实 Android 版本。'
case "$api" in 29|3[0-7]) ;; *) stop '目前支持 Android 10 到 17。' ;; esac
say "Android API $api"
checked_dir() {
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  case "$(stat -c '%u:%a' "$1")" in 0:7[0145][0145]) return 0 ;; esac
  return 1
}
PRIVATE_HOME=/data/adb
tempdir=
# 仅清理本次助手，不操作模块或用户配置。退出码原样传播。
endrc=0
# Called by the EXIT trap.
# shellcheck disable=SC2317
cleanup() {
  if [ -n "$tempdir" ]; then
    rm -f "$tempdir/lab.dex" "$tempdir/labreader"
    rmdir "$tempdir" || say '有临时程序未清理，未保存任何小区数据。'
  fi
}
trap 'endrc=$?; trap - EXIT; cleanup; exit "$endrc"' EXIT
trap 'exit 130' INT HUP TERM
digest() {
  # Only hash our newly written regular files, never a pipe or device.
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    sum=$(sha256sum "$1" </dev/null) || return 1
  else
    sum=$(toybox sha256sum "$1" </dev/null) || return 1
  fi
  sum=${sum%% *}
  [ "${#sum}" = 64 ] || return 1
  case "$sum" in *[!0-9a-f]*) return 1 ;; esac
}
# 本次内置程序经 SHA-256 核对，临时目录仅 Root 可读。拒绝外部替代路径。
unpack_gz() {
  if command -v gunzip >/dev/null 2>&1; then gunzip -c
  elif command -v gzip >/dev/null 2>&1; then gzip -dc
  else zcat; fi
}
extract() {
  if [ ! -f "$0" ] || [ ! -r "$0" ]; then say '请下载完整脚本后用 sh 加文件路径运行，不能粘贴运行。';return 1; fi
  if [ -z "$tempdir" ]; then
    checked_dir "$PRIVATE_HOME" || { say 'Root 私有目录不可用或权限不符，停止载入。';return 1; }
    scratch=$(mktemp -d "$PRIVATE_HOME/hnc-radio-v64.XXXXXXXX") || { say '无法创建本次临时目录。';return 1; }
    case "$scratch" in "$PRIVATE_HOME"/hnc-radio-v64.????????) ;; *) return 1 ;; esac
    tempdir=$scratch
    if [ -L "$tempdir" ] || [ "$(stat -c '%u:%a' "$tempdir")" != 0:700 ]; then
      say '临时目录权限检查失败，停止载入。'; return 1
    fi
  fi
  case "$1" in
    policy) dest=$tempdir/lab.dex; expected=@L@; tag=L; perm=400 ;;
    reader) dest=$tempdir/labreader; expected=@R@; tag=R; perm=500 ;;
    *) return 1 ;;
  esac
  if [ "$perm" = 400 ]; then
    sed -n "s/^#@$tag //p" "$0" | base64 -d >"$dest"
  else
    sed -n "s/^#@$tag //p" "$0" | base64 -d | unpack_gz >"$dest"
  fi
  if [ ! -s "$dest" ]; then say '内置助手提取失败，请检查脚本完整性和 base64、gzip 工具。'; return 1; fi
  if ! digest "$dest"; then say '无法读取 SHA-256，助手未启动。'; return 1; fi
  if [ "$sum" != "$expected" ]; then say '内置助手校验不一致，停止载入。请重新下载脚本。'; return 1; fi
  chmod "$perm" "$dest" || return 1
}
# Reject any unknown reply. Only category labels and a logical slot leave this process.
policy() {
  if [ "$api" -le 30 ]; then set -- slots; else set --; fi
  frame=$(CLASSPATH="$tempdir/lab.dex" timeout -k 1 7 app_process / io.hnc.applabel.RadioPolicy "$@") || {
    case "$frame" in
      LOCKED) stop '请回到机主用户并解锁。' ;;
      CALL) stop '通话中，已停止。' ;;
      CHANGED) stop '数据卡映射未能确认，已停止。' ;;
      DENIED) stop '系统拒绝读取，已停止。' ;;
      *) stop '该系统未给出可核实的偏好，已停止。' ;;
    esac
  }
  # shellcheck disable=SC2086
  set -- $frame
  case "$2" in 1|2) slot=$2 ;; *) stop '卡槽未核实。' ;; esac
  if [ "$api" -le 30 ]; then
    [ "$#" = 3 ] || stop '首选制式未核实。'
    [ "$frame" = "HNC-PREFERRED-1 $2 $3" ] || stop '首选制式未核实。'
    role=默认数据卡首选制式
    mask=$3
  else
    [ "$#" = 5 ] || stop '制式许可未核实。'
    [ "$frame" = "HNC-POLICY-1 $2 $3 $4 $5" ] || stop '制式许可未核实。'
    for item in "$3" "$5"; do
      case "$item" in LTE_NR|LTE|NR|OTHER|UNKNOWN|DENIED|UNSUPPORTED) ;; *) stop '制式回执异常。' ;; esac
    done
    role=活动数据卡用户许可
    mask=$4
  fi
  case "$mask" in LTE_NR) types='LTE 和 NR' ;; LTE|NR) types=$mask ;; OTHER) types=未含LTE或NR ;; *) stop '未取得可靠制式读数。' ;; esac
}
valid_client() {
  case "$1" in [EBD?][EL?][LUA?]) ;; *) return 1 ;; esac
  for count in "$2" "$3"; do
    case "$count" in [0-9]|[1-3][0-9]) ;; *) return 1 ;; esac
  done
  case "$1" in B??) [ "$3" -le "$2" ] ;; *) [ "$2 $3" = '0 0' ] ;; esac
}
client() {
  case "$2" in
    E??) m='两次一致 · 仅见扩展 LTE 字段' ;;
    B??) m='两次一致 · 新旧 LTE 字段并存' ;;
    D??) m='两次不同' ;;
    *) m='缺读或无法比较' ;;
  esac
  case "$2" in ?E?) l=空列表 ;; ?L?) l=报告已锁 ;; *) l=未知 ;; esac
  case "$2" in ??A) n=两次仅有成功回执，锁状态未知 ;; ??U) n=报告已解锁 ;; ??L) n=报告已锁 ;; *) n=未知 ;; esac
  say "$1 · 制式和频段配置 $m"
  case "$2" in
    B??)
      if [ "$3" -eq 0 ]; then
        say '  新旧 LTE 字段 · 缺少有效的共同频段，无法比较'
      elif [ "$4" -ne 0 ]; then
        say "  新旧 LTE 字段 · 共核对 $3 个频段，$4 个不同"
      else
        say "  新旧 LTE 字段 · $3 个可比频段全部一致"
      fi ;;
  esac
  say "  LTE 锁 $l · NR 锁 $n"
}
extract policy || stop '无法加载内置助手。'
policy
before=$frame
say "$role · 卡 $slot · $types"
say '以上读数不能证明实际驻留。'
hw=$(timeout 3 getprop ro.hardware) || hw=
maker=$(timeout 3 getprop ro.soc.manufacturer) || maker=
maker=$(printf '%s' "$maker" | tr '[:upper:]' '[:lower:]') || maker=
arch=$(uname -m) || arch=
case "$hw:$maker:$arch" in
  qcom:qti:aarch64|qcom:qualcomm:aarch64|'qcom:qualcomm technologies, inc:aarch64'|'qcom:qualcomm technologies, inc.:aarch64')
    extract reader || stop '未能载入高通读取器。'
    say '核对两个独立的高通订阅，最多约 12 秒，请勿切卡。'
    summary=$(timeout -k 1 12 "$tempdir/labreader") || stop '高通读取失败或超时。'
    policy
    [ "$before" = "$frame" ] || stop '前后读数变化，本轮结果已丢弃。'
    # Split only on spaces, with pathname expansion disabled. Reject
    # unknown, contradictory or surplus fields before printing either row.
    # shellcheck disable=SC2086
    set -- $summary
    [ "$#" = 7 ] || stop '高通回执未确认。'
    [ "$summary" = "Q64 $2 $3 $4 $5 $6 $7" ] || stop '高通回执未确认。'
    valid_client "$2" "$3" "$4" || stop '高通回执未确认。'
    valid_client "$5" "$6" "$7" || stop '高通回执未确认。'
    client 主订阅 "$2" "$3" "$4"
    client 副订阅 "$5" "$6" "$7"
    say '主副订阅不等于卡号。空列表与未知不能证明已解锁。配置一致不能证明可写或可恢复。'
    ;;
  *) say '本机未确认高通 ARM64 读取条件，仅核对 Android 偏好。' ;;
esac
say '结束 · 未修改网络，无需回切。'
exit 0
