#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# HNC GT7 Pro V6.5 standalone trial. Use the complete generated script.
set +x
set +v
set +e
set +a
set +u
set -f
umask 077
exec 2>/dev/null
unset ENV BASH_ENV LD_PRELOAD LD_LIBRARY_PATH CLASSPATH CDPATH
export PATH=/system/bin LC_ALL=C
IFS=' '
say() { printf '%s\n' "$1"; }
stop() { say "$1"; exit 2; }
say '== HNC GT7 Pro · V6.5 · 双卡试切与恢复 =='
case "$#:$1" in
  0:) mode=trial ;;
  1:--restore) mode=restore ;;
  1:--help)
    say '仅限 RMX5010 · Android 16 · 高通 ARM64。无需安装 HNC。'
    say '本机 Root 终端运行 sh hnc_gt7_v65.sh，按提示确认后才试切，可能短暂断网。'
    say '核对并恢复本版未完成的试切可运行 sh hnc_gt7_v65.sh --restore。旧版请用对应脚本。'
    exit 0 ;;
  *) stop '参数无效。请使用 --help 查看用法。' ;;
esac
uid=$(id -u) || stop '无法核对当前身份。'
[ "$uid" = 0 ] || stop '请用本机 Root 终端运行。'
if [ ! -t 0 ] || [ ! -t 1 ]; then stop '请用本机交互式终端操作，不支持管道或重定向。'; fi
for tool in timeout getprop stat app_process; do
  command -v "$tool" >/dev/null 2>&1 || stop '系统缺少必要工具。'
done
# Only property lookups have a shell timeout. Never time out the controller.
property() { timeout -k 1 3 getprop "$1" </dev/null; }
model=$(property ro.product.model) || stop '无法核对机型。'
api=$(property ro.build.version.sdk) || stop '无法核对系统版本。'
hw=$(property ro.hardware) || stop '无法核对平台。'
maker=$(property ro.soc.manufacturer) || stop '无法核对芯片厂商。'
arch=$(uname -m) || stop '无法核对 CPU 架构。'
if [ "$model" != RMX5010 ] || [ "$api" != 36 ] || [ "$hw" != qcom ] || [ "$arch" != aarch64 ]; then
  stop '本实验仅限 RMX5010 · Android 16 · 高通 ARM64。'
fi
case "$maker" in
  QTI|Qualcomm|QUALCOMM|'Qualcomm Technologies, Inc'|'Qualcomm Technologies, Inc.') ;;
  *) stop '未确认高通平台，已停止。' ;;
esac
say '无需安装 HNC。请保持机主解锁、无通话。操作可能短暂断网。'
say '请勿换卡、切换上网卡、改制式、重启或强停。请先断开热点共享和远程控制依赖。'
if [ "$mode" = trial ]; then
  say '试切前请开启系统定位以核对服务制式。实验不锁频，不上传数据。'
  say '请等待恢复结果。若中断，保持原卡并用本脚本加 --restore 核对。'
else
  say '仅核对和恢复本版待处理记录，不发起新的试切。请确认仍为原来的两张卡，卡槽未变。'
  say '请等待恢复结果。如果提示无法核对，请在系统设置检查两卡的 5G 偏好，勿反复试切。'
fi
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
    rmdir "$tempdir" || say '有本次临时助手未清理，请先核对恢复结果。'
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
    scratch=$(mktemp -d "$PRIVATE_HOME/hnc-gt7-v65.XXXXXXXX") || { say '无法创建本次临时目录。';return 1; }
    case "$scratch" in "$PRIVATE_HOME"/hnc-gt7-v65.????????) ;; *) return 1 ;; esac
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
  [ "$(stat -c '%u:%a' "$dest")" = "0:$perm" ]
}
extract policy || stop '未能载入内置 DEX，助手未启动。'
extract reader || stop '未能载入内置程序，助手未启动。'
# The controller owns confirmation, operation deadlines and recovery.
# Keep the original terminal attached. Never capture the confirmation input.
interrupted() {
  # The independent recovery helper may still need both files.
  tempdir=
  say '前台异常结束，已保留私有助手。请等待独立恢复，并用 --restore 核对。'
}
trap 'interrupted; exit 130' INT HUP TERM
"$tempdir/labreader" "$mode"
rc=$?
if [ "$rc" -ge 128 ]; then
  interrupted
elif [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then
  say '系统未能启动内置程序，请核对执行权限。'
fi
exit "$rc"
