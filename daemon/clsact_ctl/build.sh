#!/usr/bin/env bash
# build.sh — Cross-compile hnc_clsact_ctl for Android via NDK + build the BPF object.
#
# 两件事:
#   1. clang -target bpf 编 ../../src/dpid/bpf/hnc_clsact.bpf.c → ../../bin/hnc_clsact.o
#      正式构建使用同一 NDK 下的 clang 和 llvm-strip。
#   2. NDK 编 main.c → ../../bin/hnc_clsact_ctl (形态对齐 daemon/tc_netlink/build.sh)
#
# Usage:
#   export ANDROID_NDK=/path/to/android-ndk   # 仅二进制需要; .o 只需 clang
#   bash build.sh [arch]                      # arch 默认 arm64; arm = armeabi-v7a
#
# 输出: arm64 → ../../bin/hnc_clsact_ctl(原路径不变);
#       arm   → ../../bin/armeabi-v7a/hnc_clsact_ctl(v5.22, 安装期由
#               customize.sh 按 ABI 覆盖到 bin/)。BPF .o 架构无关, 始终在 ../../bin/。
#
# SPDX-License-Identifier: GPL-2.0

set -euo pipefail
cd "$(dirname "$0")"

ARCH="${1:-arm64}"
HNC_VER=$(sed -n 's/^version=//p' ../../module.prop 2>/dev/null | head -n 1 | tr -d '\r')
[ -n "$HNC_VER" ] || HNC_VER="dev"

BINDIR="../../bin"
case "$ARCH" in
    arm) OUTBIN="$BINDIR/armeabi-v7a" ;;
    *)   OUTBIN="$BINDIR" ;;
esac
mkdir -p "$BINDIR"
ANDROID_NDK="${ANDROID_NDK:-${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}}"
HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
TOOLCHAIN="$ANDROID_NDK/toolchains/llvm/prebuilt/$HOST_TAG"

# ── 1. BPF object (little-endian bpfel + strict -std=c11 -Wall -Wextra -Wcast-align -Werror) ──
if [ "${HNC_SKIP_BPF_BUILD:-0}" != "1" ]; then
    if [ -n "$ANDROID_NDK" ]; then
        BPFCC="${BPFCC:-$TOOLCHAIN/bin/clang}"
        BPF_STRIP="${BPF_STRIP:-$TOOLCHAIN/bin/llvm-strip}"
    else
        BPFCC="${BPFCC:-clang}"
        BPF_STRIP="${BPF_STRIP:-llvm-strip}"
    fi
    if ! command -v "$BPFCC" >/dev/null 2>&1; then
        if [ "$ARCH" = "host" ]; then
            echo "[build] WARN: $BPFCC not found on host, skip BPF object build"
        else
            echo "[build] ERROR: $BPFCC required to build $BINDIR/hnc_clsact.o" >&2
            exit 1
        fi
    else
        # 在同一目录暂存。编译或剥离失败时保留原件，不能把新调试对象带进安装包。
        (
            case "$BPFCC" in /*) ;; */*) BPFCC="$PWD/$BPFCC" ;; esac
            case "$BPF_STRIP" in /*) ;; */*) BPF_STRIP="$PWD/$BPF_STRIP" ;; esac
            cd ../..
            tmp=$(mktemp bin/.hnc_clsact.o.XXXXXX)
            trap 'rm -f "$tmp"' EXIT
            args=(-O2 -g -fdebug-compilation-dir=. -target bpfel -mcpu=v2 -std=c11
                  -Wall -Wextra -Wcast-align -Werror -D__TARGET_ARCH_arm64)
            echo "[build] BPF: $BPFCC ${args[*]}"
            "$BPFCC" "${args[@]}" -c src/dpid/bpf/hnc_clsact.bpf.c -o "$tmp"
            "$BPF_STRIP" -g "$tmp" || { echo "[build] ERROR: BPF strip failed: $BPF_STRIP" >&2; exit 1; }
            test -s "$tmp"
            if [ -n "${HNC_BPF_ARGS:-}" ]; then
                printf '%s\n' "${args[@]}" > "$HNC_BPF_ARGS"
            fi
            chmod 644 "$tmp"
            mv -f "$tmp" bin/hnc_clsact.o
            echo "[build] BPF strip OK: $BPF_STRIP -g bin/hnc_clsact.o"
        )
    fi
fi

# ── 2. hnc_clsact_ctl 二进制 ─────────────────────────────────
if [ "$ARCH" = "host" ]; then
    CC="${CC:-gcc}"
    CFLAGS="-O2 -std=c11 -Wall -Wextra -Wsign-compare -Wcast-align -Werror -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -fPIE"
    LDFLAGS="-pie"
    # shellcheck disable=SC2086
    $CC $CFLAGS -DHNC_VERSION="\"${HNC_VER}\"" -o "${HNC_HOST_OUT:-/tmp/hnc_clsact_ctl}" main.c $LDFLAGS
    echo "[build] Host sanity build OK"
    exit 0
fi

case "$ARCH" in
    arm64)  TARGET=aarch64-linux-android; API=28 ;;
    arm)    TARGET=armv7a-linux-androideabi; API=28 ;;
    *) echo "[build] ERROR: only arm64 / arm supported" >&2; exit 1 ;;
esac

if [ -z "${ANDROID_NDK:-}" ] || [ ! -d "$ANDROID_NDK" ]; then
    echo "[build] ERROR: set ANDROID_NDK" >&2
    exit 1
fi

CC="$TOOLCHAIN/bin/${TARGET}${API}-clang"
STRIP="$TOOLCHAIN/bin/llvm-strip"

if [ ! -x "$CC" ]; then
    echo "[build] ERROR: compiler not found: $CC" >&2
    exit 1
fi

CFLAGS="-O2 -std=c11 -Wall -Wextra -Wsign-compare -Wcast-align -Werror -D_GNU_SOURCE -DANDROID -D_FILE_OFFSET_BITS=64 -fPIE"
LDFLAGS="-pie -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384"
mkdir -p "$OUTBIN"
# shellcheck disable=SC2086
$CC $CFLAGS -DHNC_VERSION="\"${HNC_VER}\"" -o "$OUTBIN/hnc_clsact_ctl" main.c $LDFLAGS

"$STRIP" "$OUTBIN/hnc_clsact_ctl"
chmod 755 "$OUTBIN/hnc_clsact_ctl"
ls -lh "$OUTBIN/hnc_clsact_ctl"
echo "[build] OK: $OUTBIN/hnc_clsact_ctl"
