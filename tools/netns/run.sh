#!/usr/bin/env bash
# 只接受普通用户。离线编译和试验均在独立 netns 中完成。
set -euo pipefail
umask 077
if [[ $EUID != 0 && $# == 2 && $2 =~ ^(smoke|layout|ui|renew|rates|control|recovery|drain|stacked|steady|multiport|full)$ ]]; then
    mkdir -m 700 -- "$1"
    report=$(realpath "$1")
else
    echo '请用普通用户运行 ./tools/netns/run.sh 新建报告目录 smoke|layout|ui|renew|rates|control|recovery|drain|stacked|steady|multiport|full' >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# 只传只读源码和刚创建的空输出目录，不传宿主网络设备、套接字或账号目录。
unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc \
    --propagation private bash ./tools/netns/enter.sh \
    "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/pid)" "$report" "$tmp" "$2"
