#!/system/bin/sh
# 只运行只读计划和私有快照复制。以文件的实际修改秒为基准，不改宿主时钟。
pf_start() {
    test_start "$1"
    pf_base="$HNC_TEST_DIR"
    pf_json="$pf_base/data/devices.json"
    pf_flat="$pf_base/run/devices.flat"
    pf_mac=aa:bb:cc:dd:ee:07
    pf_ip=192.168.43.7
    pf_do=
    printf '{"whitelist_mode":true,"devices":{"%s":{"ip":"192.168.43.99","mark_id":7,"whitelist":true,"down_mbps":8}}}\n' "$pf_mac" > "$pf_base/data/rules.json"
    printf '{"%s":{"ip":"%s","online":true}}\n' "$pf_mac" "$pf_ip" > "$pf_json"
    printf '%s %s wlan2\n' "$pf_mac" "$pf_ip" > "$pf_flat"
    pf_stamp=$(stat -c %Y "$pf_json")
    echo "$pf_stamp" > "$pf_base/now"
    # BusyBox 独立模式的内置命令会绕过 PATH，故在同一测试子进程中替换三个只读入口。
    cat > "$pf_base/read" <<'READ'
date() { cat "$HNC_DIR/now"; }
stat() {
    if [ "$PF_ACTION" = bad_stat ] && [ "${3:-}" = "$HNC_DIR/data/devices.json" ]; then
        command stat "$@" | sed 's/:[^:]*$/:?/'
    else
        command stat "$@"
    fi
}
cmp() {
    [ "$PF_ACTION" != no_cmp ] || return 127
    command cmp "$@"
}
. "$HNC_DIR/bin/tc_restore_plan.sh"
READ
}
pf_run() {
    HNC_DIR="$pf_base" PF_ACTION="$pf_do" timeout 5 sh "$pf_base/read" wlan2 "$@"
}
pf_empty() {
    pf_want=$1; shift
    pf_rc=0
    pf_run "$@" > "$pf_base/out" 2> "$pf_base/err" || pf_rc=$?
    [ "$pf_rc" = "$pf_want" ] && [ ! -s "$pf_base/out" ]
}
pf_expect() {
    pf_addr=$1
    [ "$(pf_run)" = "device $pf_mac 7 $pf_addr 8 0 0 0 0 0 0 0" ] &&
        [ "$(pf_run --repairs-app)" = "repair $pf_mac 7 $pf_addr 8 0 0 1 0 0 0" ]
}
for pf_kind in json flat; do
    pf_start "旧设备表 $pf_kind 的地址只在原文件时间窗内可用，不从存档 IP 回填"
    if [ "$pf_kind" = flat ]; then rm "$pf_json"; pf_stamp=$(stat -c %Y "$pf_flat"); fi
    pf_ok=yes
    for pf_age in 90 -5 91 -6; do
        echo "$((pf_stamp + pf_age))" > "$pf_base/now"
        case "$pf_age" in
            90|-5) pf_expect "$pf_ip" && [ "$(pf_run --clients)" = "client $pf_mac $pf_ip 1 7 8 1 0 0 1" ] || pf_ok=no ;;
            *) pf_expect - && pf_empty 3 --clients || pf_ok=no ;;
        esac
        [ "$pf_ok" = yes ] || break
    done
    if [ "$pf_ok" = yes ]; then test_pass; else test_fail "错误年龄 $pf_age"; fi
done

pf_start '过期权威表不回退到新 flat，不据此清理，防火墙私有快照也保留原时间'
pf_snapshot="$pf_base/run/.iptables.a7Cd01"
mkdir "$pf_snapshot"
touch -t 202001010000 "$pf_json"
if ( . "$pf_base/bin/hnc_iptables_lifecycle.sh" && _hncip_snapshot "$pf_json" "$pf_snapshot/devices.json" 4194304 keep_time ) &&
    pf_empty 3 --clients "$pf_snapshot" && pf_empty 3 --stale && pf_expect - &&
    [ "$(pf_run --slots)" = "client $pf_mac - 0 7 8 1 0 0 0" ] &&
    [ "$(pf_run --whitelist)" = "$(printf 'true\n%s' "$pf_mac")" ] &&
    [ "$(pf_run --firewall)" = "mark $pf_mac 7" ]; then test_pass
else test_fail '旧表影响配置或在复制后复活'; fi

pf_start '当前文件中逐条过期和显式离线的行不恢复地址，保留在线行和各行存在性'
printf '{"%s":{"ip":"%s","last_seen":%s},"aa:bb:cc:dd:ee:08":{"ip":"192.168.43.8","last_seen":%s},"aa:bb:cc:dd:ee:09":{"online":false,"ip":"192.168.43.9"}}\n' \
    "$pf_mac" "$pf_ip" "$pf_stamp" "$((pf_stamp-91))" > "$pf_json"
if pf_expect "$pf_ip" && pf_run --clients > "$pf_base/out" &&
    grep -Fqx "client $pf_mac $pf_ip 1 7 8 1 0 0 1" "$pf_base/out" &&
    [ "$(grep -c ' - 0 0 0 0 0 0 1$' "$pf_base/out")" = 2 ]; then test_pass
else test_fail '逐条证据丢失或被同表其他行覆盖'; fi

# 在原有快照已复制、真实校验尚未返回时换代。换主文件大小和 mtime 都相同。
pf_interrupt() {
    mv "$pf_base/bin/json_guard.sh" "$pf_base/bin/orig"
    cat > "$pf_base/bin/json_guard.sh" <<'GUARD'
set -eu
sh "$HNC_DIR/bin/orig" "$@"
case "$1" in */live) ;; *) exit 0 ;; esac
src="$HNC_DIR/data/devices.json"
case "$PF_ACTION" in
    switch|same|promote|no_cmp)
        ref=$src
        if [ "$PF_ACTION" = promote ]; then
            ref="$HNC_DIR/run/devices.flat"
            echo '{}' > "$src.next"
        elif [ "$PF_ACTION" = same ] || [ "$PF_ACTION" = no_cmp ]; then cp "$src" "$src.next"
        else sed 's/ee:07/ee:08/' "$src" > "$src.next"; fi
        touch -r "$ref" "$src.next"
        mv "$src.next" "$src" ;;
    expire) echo "$(( $(cat "$HNC_DIR/now") + 1 ))" > "$HNC_DIR/now" ;;
esac
GUARD
}
for pf_mode in '' --clients --repairs --repairs-app --stale; do
    pf_start "校验期间同秒同大小换主，${pf_mode:-普通恢复} 不输出任何旧地址或清理凭据"
    pf_interrupt
    pf_do=switch
    if pf_empty 1 "$pf_mode"; then test_pass; else test_fail "rc=$pf_rc $(cat "$pf_base/out")"; fi
done
pf_start '校验 flat 期间出现权威 JSON 时不能继续使用退化地址'
pf_interrupt
rm "$pf_json"
pf_do=promote
if pf_empty 1 --clients; then test_pass; else test_fail "rc=$pf_rc $(cat "$pf_base/out")"; fi

pf_start '校验中跨过 90 秒上限时，不以复制瞬间的新鲜度授权地址恢复'
pf_interrupt
pf_do=expire
echo "$((pf_stamp+90))" > "$pf_base/now"
if pf_empty 3 --clients; then test_pass; else test_fail "rc=$pf_rc $(cat "$pf_base/out")"; fi

pf_start '仅原子刷新相同内容时仍能完成恢复'
pf_interrupt
pf_do=same
if pf_expect "$pf_ip"; then test_pass; else test_fail '相同内容的周期刷新导致饥饿'; fi

pf_start '读取修改时间成功退出却缺少有效数值时，不把比较错误当成新鲜'
pf_do=bad_stat
if pf_empty 1 --clients; then test_pass; else test_fail "rc=$pf_rc $(cat "$pf_base/out")"; fi

pf_start '校验时设备表刚过期，默认恢复保留 MAC 限速但不恢复旧 IP'
pf_interrupt
pf_do=expire
echo "$((pf_stamp+90))" > "$pf_base/now"
if [ "$(pf_run)" = "device $pf_mac 7 - 8 0 0 0 0 0 0 0" ]; then test_pass
else test_fail '跨过设备表有效期后未安全降级'; fi

pf_start '文件有效但一行在校验期间单独过期，不能丢掉同时有效的设备'
pf_interrupt
pf_do=expire
printf '{"%s":{"ip":"%s","last_seen":%s},"aa:bb:cc:dd:ee:08":{"ip":"192.168.43.8","last_seen":%s}}\n' \
    "$pf_mac" "$pf_ip" "$pf_stamp" "$((pf_stamp-90))" > "$pf_json"
if pf_run --clients > "$pf_base/out" &&
    grep -Fqx "client $pf_mac $pf_ip 1 7 8 1 0 0 1" "$pf_base/out" &&
    grep -Fqx 'client aa:bb:cc:dd:ee:08 - 0 0 0 0 0 0 1' "$pf_base/out"; then test_pass
else test_fail "时间边界不能改变其它地址的证据 $(cat "$pf_base/out")"; fi

pf_start '设备表已换代而没有比对工具时，拒绝猜测两份内容相同'
pf_interrupt
pf_do=no_cmp
if pf_empty 1 --clients; then test_pass; else test_fail "rc=$pf_rc $(cat "$pf_base/out")"; fi
