#!/usr/bin/env bash
# 离线单元测试也会用到本地 HTTP 监听和 DNS。仅给测试进程回环接口。
set -euo pipefail
(( $# > 0 )) || exit 64
outer=$(readlink /proc/self/ns/net)
inner='
    set -euo pipefail
    [[ $(readlink /proc/self/ns/net) != "$1" && $(ip -o link | wc -l) -eq 1 ]]
    [[ -z $(ip -4 route show default) && -z $(ip -6 route show default) ]]
    ip link set lo up
    shift
    # 让本层担任命名空间的 PID 1。锁和恢复逻辑需要区分 init 与普通调用者。
    "$@"
    exit "$?"
'
# 托管 runner 的 AppArmor 可能禁用用户命名空间。特权仅用于新建独立空间和启用其中的 lo。
# 先恢复 runner 自身的用户与组，再用原有工具链执行单测。不在宿主网络兜底。
if [[ ${GITHUB_ACTIONS:-} == true && $EUID != 0 ]]; then
    exec sudo -n /usr/bin/unshare --net --pid --fork --kill-child --mount-proc \
        /bin/bash -ceu "$inner" -- "$outer" \
        /usr/bin/setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
        /usr/bin/env -i HOME="$HOME" PATH="$PATH" LANG=C.UTF-8 USER="$(id -un)" \
        JAVA_HOME="${JAVA_HOME:-}" GOPROXY=off GOTELEMETRY=off GOTOOLCHAIN=local \
        GOMODCACHE="$(go env GOMODCACHE)" GOCACHE="$(go env GOCACHE)" "$@"
fi
export GOPROXY=off GOTELEMETRY=off GOTOOLCHAIN=local
# 在本机的单 UID 映射中，普通用户变成空间内的 root。
# 去掉绕过只读权限的能力，使与 runner 相同的文件权限用例也能执行。
exec unshare --user --map-root-user --net --pid --fork --kill-child --mount-proc \
    bash -ceu "$inner" -- "$outer" \
    setpriv --bounding-set=-dac_override,-dac_read_search "$@"
