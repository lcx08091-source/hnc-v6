#!/system/bin/sh
# sh test/run_all.sh unit/test_self_firewall_status620
# 只使用临时目录、伪包名表与双栈命令替身。不探测或修改宿主网卡、路由及防火墙。
(
set -eu
root=${HNC_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
work=$(mktemp -d "${TMPDIR:-/tmp}/hnc-sf.XXXXXX") || exit 1
[ -n "$work" ] && [ -d "$work" ] && [ ! -L "$work" ] || exit 1
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/run" "$work/bin" "$work/mock" "$work/data" "$work/logs"
cp "$root/bin/self_firewall_sync.sh" "$root/bin/json_guard.sh" "$work/bin/"
# BusyBox ash 可直接选取内置 awk，注入层显式走同一份替身，底层仍用环境原有 awk。
cat > "$work/bin/hnc_env.sh" <<'ENV'
awk() { "$HNC_DIR/mock/awk" "$@"; }
# 只测试持有者的存活判定，不向宿主进程发送任何信号。
kill() {
    case "$*" in
        '-0 2147483001') return 0 ;;
        '-0 2147483002') echo "No such process" >&2; return 1 ;;
        *) echo "Permission denied" >&2; return 1 ;;
    esac
}
sleep() { :; }
ENV
export HNC_DIR="$work" HNC_TEST_MODE=1 HNC_PACKAGES_LIST="$work/packages.list"
export HNC_SELF_FW_ROUTES_TEXT='default dev rmnet_data0
default dev tun0
default dev wlan1'
unset HNC_SELF_FW_CELL_VPN
export MOCK_LOG="$work/commands"
export ORIGINAL_AWK
executable() (
    IFS=:
    for d in $PATH; do
        case "$d" in /*) if [ -f "$d/$1" ] && [ -x "$d/$1" ]; then printf '%s\n' "$d/$1"; exit 0; fi ;; esac
    done
    exit 1
)
ORIGINAL_AWK=$(executable awk)
shell=$(executable sh)
printf '#!%s\n' "$shell" > "$work/mock/awk"
cat >> "$work/mock/awk" <<'AWK'
if [ "$1" = -v ]; then
    case "$2:${SF_FAULT:-}" in
        pkgs_file=*:parse) exit 7 ;;
        pkgs_file=*:truncated) echo "META 0 0"; exit 0 ;;
        pkgs_file=*:swap_lock)
            mv "$HNC_DIR/run/self_firewall.lock" "$HNC_DIR/run/old-lock"
            mkdir "$HNC_DIR/run/self_firewall.lock"
            cp "$HNC_DIR/run/old-lock/pid" "$HNC_DIR/run/self_firewall.lock/pid"
            ;;
        pkgs_file=*:meta) echo "META invalid 0"; exit 0 ;;
        pkgs_file=*:swap) printf 'null\n' > "$HNC_DIR/data/next"
                          mv "$HNC_DIR/data/next" "$HNC_DIR/data/self_firewall.json" ;;
    esac
fi
exec "$ORIGINAL_AWK" "$@"
AWK
printf '#!%s\n' "$shell" > "$work/mock/net"
cat >> "$work/mock/net" <<'NET'
printf '%s %s\n' "${0##*/}" "$*" >> "$MOCK_LOG"
case "$0" in
    */ip) exit 99 ;;
    *-restore)
        cat >> "$MOCK_LOG"
        case "${SF_FAULT:-}:$*" in
            old:"-w 2 --noflush") exit 2 ;;
            old:"-w --noflush") exec sleep 15 ;;
        esac
        if [ "${SF_FAULT:-}" = during ]; then
            printf '%s\n' '{"uid_rules":[],"blocked_domains":["now.test.example"]}' > "$HNC_DIR/data/next"
            mv "$HNC_DIR/data/next" "$HNC_DIR/data/self_firewall.json"
        fi
        exit 0 ;;
esac
case "${SF_FAULT:-}:${0##*/}:$*" in
    permission6:ip6tables:*"-D OUTPUT -j HNC_SELF_UID"*) echo "ip6tables: ip6table_filter: Permission denied" >&2; exit 1 ;;
    missing6:ip6tables:*"-D OUTPUT"*) echo "ip6tables: Module ip6table_filter not found" >&2; exit 1 ;;
    busy6:ip6tables:*"-D OUTPUT -j HNC_SELF_UID"*) echo "xtables lock busy" >&2; exit 4 ;;
    busy4:iptables:*"-F HNC_SELF_DNS"*) echo "operation not permitted" >&2; exit 1 ;;
    busy:iptables:*"-X HNC_SELF_UID"*|busy:ip6tables:*"-X HNC_SELF_UID"*) echo "chain is busy" >&2; exit 1 ;;
    absent:*:*"-F "*|absent:*:*"-X "*) echo "No chain/target/match by that name." >&2; exit 1 ;;
    *:*:*"-D OUTPUT"*) echo "Bad rule (does a matching rule exist in that chain?)." >&2; exit 1 ;;
esac
exit 0
NET
chmod 700 "$work/mock/awk" "$work/mock/net"
for bin in ip iptables ip6tables iptables-restore ip6tables-restore; do
    ln -s net "$work/mock/$bin"
done
export PATH="$work/mock:$PATH"
export HNC_IPT="$work/mock/iptables" HNC_IP6T="$work/mock/ip6tables"
export HNC_IPT_RESTORE="$work/mock/iptables-restore" HNC_IP6T_RESTORE="$work/mock/ip6tables-restore"
cfg="$work/data/self_firewall.json"
apps="$work/packages.list"
failed=0
export SF_FAULT=""
fail() { echo "FAIL $1 rc=$rc output=$(tail -1 "$work/output") calls=$(wc -l < "$MOCK_LOG")"; failed=$((failed+1)); }
run() {
    : > "$MOCK_LOG"
    rc=0
    timeout 5 "$shell" "$work/bin/self_firewall_sync.sh" "$1" > "$work/output" 2>&1 || rc=$?
}
valid() {
    rm -f "$cfg" "$apps"
    printf '%s\n' '{"version":1,"uid_rules":[{"uid":10123,"mode":"block_cellular","pkg":"test.alpha"},{"uid":10124,"mode":"block_all","pkg":"test.masked"}],"blocked_domains":[{"domain":"tracker.test.example"}]}' > "$cfg"
    printf '%s\n' "test.alpha 10123 0" "com.google.android.webview 10124 0" > "$apps"
}
reject() {
    run apply
    if [ "$rc" = 14 ] && [ ! -s "$MOCK_LOG" ] && grep -q '^SELF_FIREWALL=error' "$work/output"; then
        echo "PASS reject $1"
    else
        fail "$1"
    fi
}
valid
run apply
if [ "$rc" = 0 ] && grep -q 'SELF_FIREWALL=on uid_rules=1 blocked_domains=1' "$work/output" &&
    grep -q 'uid-owner 10123 ' "$MOCK_LOG" && grep -q 'uid-owner 20123 ' "$MOCK_LOG" &&
    grep -q '^ip6tables-restore ' "$MOCK_LOG" && ! grep -q 'uid-owner 10124 ' "$MOCK_LOG"; then
    echo "PASS valid dual stack and shared UID guard"
else
    fail valid
fi
SF_FAULT=old
run apply
if [ "$rc" = 0 ] && grep -qx 'iptables-restore -w 2 --noflush' "$MOCK_LOG" &&
    grep -qx 'ip6tables-restore --noflush' "$MOCK_LOG" && ! grep -q 'restore -w --noflush' "$MOCK_LOG" &&
    [ ! -e "$work/run/self_firewall.lock" ]; then echo "PASS legacy restore"; else fail legacy_restore; fi
SF_FAULT=""
for bad in '' '{' 'null' '{}' '{"uid_rules":[]} trailing' '{"uid_rules":[{}]}' \
    '{"uid_rules":[],"uid_rules":[]}' '{"blocked_domains":[{}]}' '{"metadata":{"uid_rules":[]}}' \
    '{"uid_rules":[{"uid":10123,"mode":"wrong"}]}' '{"uid_rules":[],"blocked_domains":{}}'; do
    printf '%s' "$bad" > "$cfg"
    reject "invalid $bad"
done
rm -f "$cfg"
reject missing
valid
mv "$cfg" "$work/old"
ln -s "$work/old" "$cfg"
reject symlink
rm "$cfg"
mkfifo "$cfg"
reject fifo
valid
for SF_FAULT in parse meta truncated swap; do
    reject "$SF_FAULT"
done
SF_FAULT=""
valid
rm "$apps"
reject missing_packages
printf 'test.alpha 10123\ninvalid\n' > "$apps"
reject partial_packages
printf 'test.broken! 10123 0\n' > "$apps"
reject malformed_package
mv "$apps" "$work/old_apps"
ln -s "$work/old_apps" "$apps"
reject linked_packages
rm "$apps"
mkfifo "$apps"
reject fifo_packages
valid
printf '%s\n' '{"uid_rules":[],"blocked_domains":["tracker.test.example"]}' > "$cfg"
rm "$apps"
run apply
if [ "$rc" = 0 ] && grep -q 'SELF_FIREWALL=on uid_rules=0 blocked_domains=1' "$work/output"; then
    echo "PASS DNS only without packages"
else
    fail only_domains
fi
printf '%s\n' '{"uid_rules":[],"blocked_domains":[]}' > "$cfg"
run apply
if [ "$rc" = 0 ] && grep -q '^SELF_FIREWALL=off' "$work/output" &&
    grep -q -- '-F HNC_SELF_UID' "$MOCK_LOG" && grep -q -- '-F HNC_SELF_DNS' "$MOCK_LOG"; then
    echo "PASS explicit empty"
else
    fail empty
fi
# 按栈回报删除故障，明确不存在是幂等成功；单链撤销也不能被另一条链的成功掩盖。
for SF_FAULT in busy6 busy4 busy permission6; do
    for mode in apply flush; do
        run "$mode"
        if [ "$rc" -ne 0 ] && grep -q '^SELF_FIREWALL=error' "$work/output" &&
            grep -q '^iptables .*HNC_SELF_UID' "$MOCK_LOG" && grep -q '^ip6tables .*HNC_SELF_DNS' "$MOCK_LOG"; then
            echo "PASS $mode reports $SF_FAULT"
        else
            fail "$mode $SF_FAULT"
        fi
    done
done
SF_FAULT=missing6
run apply
if [ "$rc" = 0 ] && grep -q '^SELF_FIREWALL=off' "$work/output"; then echo "PASS missing IPv6 filter"; else fail missing6; fi
SF_FAULT=absent
run apply
if [ "$rc" = 0 ] && grep -q '^SELF_FIREWALL=off' "$work/output"; then echo "PASS absent"; else fail absent; fi
SF_FAULT=busy6
printf '%s\n' '{"uid_rules":[],"blocked_domains":["tracker.test.example"]}' > "$cfg"
run apply
if [ "$rc" -ne 0 ] && grep -q '^SELF_FIREWALL=error' "$work/output" &&
    grep -q '^ip6tables-restore ' "$MOCK_LOG"; then echo "PASS partial cleanup"; else fail partial_cleanup; fi
SF_FAULT=""
# 旧版小写记录仅允许唯一匹配。共享成员增减和原包换号都要求重新选择。
valid
printf '%s\n' 'test.Capital 10123 0' 'test.other 110123 0' > "$apps"
printf '%s\n' '{"uid_rules":[{"uid":10123,"pkg":"test.capital","mode":"block_all"},{"uid":110123,"pkg":"test.Capital","mode":"block_all"}]}' > "$cfg"
run apply
if [ "$rc" = 0 ] && grep -q 'uid-owner 20123 ' "$MOCK_LOG" && ! grep -q 'uid-owner 110123 ' "$MOCK_LOG"; then
    echo "PASS legacy case and profile"
else fail legacy_case; fi
printf '%s\n' '{"uid_rules":[{"uid":10123,"pkg":"test.ab","packages":["test.ab","test.sibling"],"mode":"block_all"}]}' > "$cfg"
printf '%s\n' "test.sibling 10123 0" "test.ab 10123 0" > "$apps"
run apply
if [ "$rc" = 0 ] && grep -q 'uid-owner 10123 ' "$MOCK_LOG" && grep -q 'uid-owner 20123 ' "$MOCK_LOG"; then
    echo "PASS shared reordered"
else fail shared; fi
for owners in "test.ab 10123" "test.other 10123\ntest.ab 10199" "test.ab 10123\ntest.sibling 10123\ntest.more 10123"; do
    printf '%b\n' "$owners" > "$apps"
    run apply
    if [ "$rc" = 0 ] && grep -q '^SELF_FIREWALL=off' "$work/output" &&
        grep -q 'reselect' "$work/output" && ! grep -q 'uid-owner ' "$MOCK_LOG"; then
        echo "PASS changed members"
    else fail members; fi
done
printf '{' > "$cfg"
run flush
if [ "$rc" = 0 ] && grep -q -- '-F HNC_SELF_UID' "$MOCK_LOG"; then
    echo "PASS explicit flush"
else
    fail flush
fi

valid
for kind in link fifo; do
    if [ "$kind" = fifo ]; then mkfifo "$work/run/hnc_state"; else
        printf 'ACTIVE:wlan1\n' > "$work/old-state"
        ln -s "$work/old-state" "$work/run/hnc_state"
    fi
    run apply
    if [ "$rc" = 0 ] && grep -q 'uid-owner 10123 ' "$MOCK_LOG" && ! grep -q -- '-o Meta ' "$MOCK_LOG"; then
        echo "PASS refused $kind AP hint"
    else
        fail "AP hint $kind"
    fi
    rm -f "$work/run/hnc_state"
done
printf '%s\n' '{"uid_rules":[{"uid":10123,"pkg":"test.alpha","mode":"block_all"}],"blocked_domains":[]}' > "$cfg"
SF_FAULT=during
run apply
if [ "$rc" = 14 ] && grep -q 'uid-owner 10123 ' "$MOCK_LOG" && ! grep -q -- '-F HNC_SELF_DNS' "$MOCK_LOG"; then
    echo "PASS new DNS rule protected during UID apply"
else
    fail changed_during_apply
fi
SF_FAULT=""
valid
lock="$work/run/self_firewall.lock"
for kind in held new broken unknown fifo extra symbolic json; do
    case "$kind" in
        json) mkdir "$work/run/json.lock"; printf '%s\n' "2147483001" > "$work/run/json.lock/pid" ;;
        *) mkdir "$lock"; printf '1\n' > "$lock/ts" ;;
    esac
    case "$kind" in
        held) printf '2147483001\n' > "$lock/pid" ;;
        broken) printf 'wrong\n' > "$lock/pid" ;;
        unknown) printf '2147483003\n' > "$lock/pid" ;;
        fifo) mkfifo "$lock/pid" ;;
        extra) printf '2147483002\n' > "$lock/pid"; printf keep > "$lock/.private" ;;
        symbolic) ln -s "$work/old_apps" "$lock/pid" ;;
    esac
    case "$kind" in new|json) ;; *) touch -t 202001010000 "$lock" ;; esac
    run apply
    if [ "$rc" = 11 ] && [ ! -s "$MOCK_LOG" ] &&
        { [ "$kind" = json ] || [ -f "$lock/ts" ]; } &&
        { [ "$kind" != json ] || [ -f "$work/run/json.lock/pid" ]; }; then
        echo "PASS retained lock $kind"
    else
        fail "retained lock $kind"
    fi
    rm -rf "$lock" "$work/run/json.lock"
done
for kind in dead abandoned; do
    mkdir "$lock"
    if [ "$kind" = dead ]; then printf '2147483002\n' > "$lock/pid"; fi
    touch -t 202001010000 "$lock"
    run apply
    if [ "$rc" = 0 ] && [ -s "$MOCK_LOG" ] && [ ! -e "$lock" ]; then
        echo "PASS recovered lock $kind"
    else
        fail "recovery $kind"
    fi
    rm -rf "$lock"
done
SF_FAULT=swap_lock
run apply
if [ "$rc" = 11 ] && [ ! -s "$MOCK_LOG" ] && [ -f "$lock/pid" ]; then
    echo "PASS retained replacement lock"
else
    fail replacement_lock
fi
rm -rf "$lock" "$work/run/old-lock"
SF_FAULT=""
# 与 Go 的 --dry-run 无包表测试对齐，确认单 IP 与 Wi-Fi/蜂窝条件。
printf '%s\n' '{"version":1,"uid_rules":[{"uid":10123,"mode":"block_cellular","app_name":"阅读器"},{"uid":10150,"mode":"allow","block_targets":["203.0.113.88"]}],"blocked_domains":[]}' > "$cfg"
: > "$MOCK_LOG"
if HNC_PACKAGES_LIST="" HNC_SELF_FW_ROUTES_TEXT='default dev rmnet_data0
default dev tun0' timeout 5 "$shell" "$work/bin/self_firewall_sync.sh" apply --dry-run >"$work/output" 2>&1 &&
    grep -q -- '-o Meta -m owner --uid-owner 10123' "$work/output" &&
    grep -q -- '-d 203.0.113.88 -m owner --uid-owner 10150' "$work/output" && [ ! -s "$MOCK_LOG" ]; then
    echo "PASS offline dry run"
else
    fail dry
fi
if [ -n "$(ls -A "$work/run")" ]; then fail leaked_temporary_state; fi
echo "failed=$failed"
[ "$failed" -eq 0 ]
)
exit $?
