#!/system/bin/sh
if ! command -v test_start >/dev/null 2>&1; then
    exec sh "$(cd "$(dirname "$0")/.." && pwd)/run_all.sh" "unit/$(basename "$0" .sh)"
fi
# DPI v2+: dns_takeover.sh —— DNS 接管的 nat DNAT/REDIRECT 回退 / 透明代理避让 / INPUT 放行 / 拆除 / 计数

DSCRIPT="$HNC_REPO_ROOT/bin/dns_takeover.sh"

dseed() {
mkdir -p "$HNC_TEST_DIR/data" "$HNC_TEST_DIR/run" "$HNC_TEST_DIR/logs"
rm -f "$HNC_TEST_DIR"/fail.* "$HNC_TEST_DIR"/list.* "$HNC_TEST_DIR"/has_chain.* "$HNC_TEST_DIR"/save.*
# 桩保存 HNC 本次实际写入的链、跳转及规则，外部只读规则另存 save.*。
# fail.* 模拟非零退出，noop.* 模拟命令返回 0 却没有实际修改。
rm -f "$HNC_TEST_DIR"/rules.* "$HNC_TEST_DIR"/noop.* "$HNC_TEST_DIR/run/dns_takeover.v6"
cp "$HNC_REPO_ROOT/test/fixtures/dns_takeover_iptables.sh" "$HNC_TEST_DIR/ipt_stub.sh" || return 1
: > "$HNC_TEST_DIR/ipt.log"
}
drun_raw() {
    STUB_DIR="$HNC_TEST_DIR" IPT_LOG="$HNC_TEST_DIR/ipt.log" \
    HNC_IPT="env FAM=4 sh $HNC_TEST_DIR/ipt_stub.sh" HNC_IP6T="env FAM=6 sh $HNC_TEST_DIR/ipt_stub.sh" \
    HNC_DIR="$HNC_TEST_DIR" sh "$DSCRIPT" "$@" 2>/dev/null
}
drun() { drun_raw "$@" | tail -1; }
L() { cat "$HNC_TEST_DIR/ipt.log"; }

test_start "dns_takeover: apply v4 → DNAT per gateway addr (udp+tcp), INPUT accept, PREROUTING linked last"
dseed
out=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1,192.168.43.67)
Lg=$(L)
nlink=$(echo "$Lg" | grep -n -- "^4 -t nat -I PREROUTING 1 -j HNC_DNSTK$" | cut -d: -f1)
nlast=$(echo "$Lg" | grep -n -- "^4 -t nat -A HNC_DNSTK " | tail -1 | cut -d: -f1)
[ "$out" = "DNSTK=on iface=wlan2 port=15353 rules=4 v6=0" ] \
  && echo "$Lg" | grep -q -- "^4 -t nat -A HNC_DNSTK -i wlan2 -d 192.168.43.1 -p udp --dport 53 -j DNAT --to-destination 192.168.43.1:15353$" \
  && echo "$Lg" | grep -q -- "^4 -t nat -A HNC_DNSTK -i wlan2 -d 192.168.43.67 -p tcp --dport 53 -j DNAT --to-destination 192.168.43.1:15353$" \
  && echo "$Lg" | grep -q -- "^4 -t filter -A HNC_DNSTK_IN -i wlan2 -p udp --dport 15353 -j ACCEPT$" \
  && echo "$Lg" | grep -q -- "^4 -t filter -I INPUT 1 -j HNC_DNSTK_IN$" \
  && [ -n "$nlink" ] && [ -n "$nlast" ] && [ "$nlast" -lt "$nlink" ] \
  && ! echo "$Lg" | grep -q -- "OUTPUT" \
  && ! echo "$Lg" | grep -q -- "^6 .* -A " && test_pass || test_fail "out=$out"

test_start "dns_takeover: only -i <hotspot> inbound + gateway -d (never the phone's own traffic / foreign resolvers)"
dseed
drun apply ap0 15353 10.0.0.1 10.0.0.1 >/dev/null
# 每条 DNAT 都必须带 -i ap0 与 -d 10.0.0.1, 且不能出现在 OUTPUT
n_all=$(grep -c -- "-A HNC_DNSTK .*DNAT" "$HNC_TEST_DIR/ipt.log")
n_ok=$(grep -c -- "-A HNC_DNSTK -i ap0 -d 10.0.0.1 -p .* --dport 53 -j DNAT" "$HNC_TEST_DIR/ipt.log")
[ "$n_all" = 2 ] && [ "$n_ok" = 2 ] && ! grep -q "OUTPUT" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "all=$n_all ok=$n_ok"

test_start "dns_takeover: idempotent — every apply tears down first, identical rule set"
dseed
drun apply wlan2 15353 192.168.43.1 192.168.43.1 >/dev/null
grep -- " -A \| -I " "$HNC_TEST_DIR/ipt.log" > "$HNC_TEST_DIR/r1"
: > "$HNC_TEST_DIR/ipt.log"
out=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1)
grep -- " -A \| -I " "$HNC_TEST_DIR/ipt.log" > "$HNC_TEST_DIR/r2"
first_add=$(grep -n -- " -A \| -I \| -N " "$HNC_TEST_DIR/ipt.log" | head -1 | cut -d: -f1)
del=$(grep -n -- "^4 -t nat -D PREROUTING -j HNC_DNSTK$" "$HNC_TEST_DIR/ipt.log" | head -1 | cut -d: -f1)
xx=$(grep -n -- "^4 -t nat -X HNC_DNSTK$" "$HNC_TEST_DIR/ipt.log" | head -1 | cut -d: -f1)
[ "$out" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=0" ] && cmp -s "$HNC_TEST_DIR/r1" "$HNC_TEST_DIR/r2" \
  && [ -n "$del" ] && [ -n "$xx" ] && [ "$del" -lt "$first_add" ] && [ "$xx" -lt "$first_add" ] \
  && grep -q -- "^6 -t nat -D PREROUTING -j HNC_DNSTK$" "$HNC_TEST_DIR/ipt.log" \
  && grep -q -- "^4 -t filter -D INPUT -j HNC_DNSTK_IN$" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out del=$del first=$first_add"

test_start "dns_takeover: remove → unlink + flush + delete (v4+v6), adds nothing, repeatable"
dseed
out=$(drun remove)
out2=$(drun remove)
Lg=$(L)
[ "$out" = "DNSTK=off" ] && [ "$out2" = "DNSTK=off" ] \
  && echo "$Lg" | grep -q -- "^4 -t nat -D PREROUTING -j HNC_DNSTK$" \
  && echo "$Lg" | grep -q -- "^4 -t nat -F HNC_DNSTK$" \
  && echo "$Lg" | grep -q -- "^4 -t nat -X HNC_DNSTK$" \
  && echo "$Lg" | grep -q -- "^4 -t filter -X HNC_DNSTK_IN$" \
  && echo "$Lg" | grep -q -- "^6 -t nat -X HNC_DNSTK$" \
  && ! echo "$Lg" | grep -q -- " -A \| -I \| -N " && test_pass || test_fail "out=$out"

test_start "dns_takeover: bad args / injection rejected, nothing touched"
dseed
o1=$(drun apply 'wlan2;reboot' 15353 192.168.43.1 192.168.43.1); r1=$?
o2=$(drun apply wlan2 53 192.168.43.1 192.168.43.1)
o3=$(drun apply wlan2 15353 '1.2.3.4;id' 192.168.43.1)
o4=$(drun apply wlan2 15353 192.168.43.300 192.168.43.1)
o5=$(drun bogus)
[ "$o1" = "DNSTK=error bad_args" ] && [ "$o2" = "DNSTK=error bad_args" ] && [ "$o3" = "DNSTK=error bad_args" ] \
  && [ "$o4" = "DNSTK=error bad_args" ] && [ -z "$o5" ] \
  && ! grep -q -- " -A \| -I \| -N \|reboot\|id" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "o1=$o1 o2=$o2 o3=$o3 o4=$o4"

test_start "dns_takeover: bad dst entries filtered, empty dst list falls back to listen addr"
dseed
out=$(drun apply wlan2 15353 192.168.43.1 '192.168.43.9,$(id),1.2.3,::1')
Lg=$(L)
o2=$(: > "$HNC_TEST_DIR/ipt.log"; drun apply wlan2 15353 192.168.43.1 '')
[ "$out" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=0" ] \
  && echo "$Lg" | grep -q -- "-d 192.168.43.9 -p udp" && ! echo "$Lg" | grep -q -- "1.2.3 \|id)\|-d ::1" \
  && [ "$o2" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=0" ] \
  && grep -q -- "-d 192.168.43.1 -p tcp --dport 53 -j DNAT" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out o2=$o2"

test_start "dns_takeover: DNAT unsupported → falls back to REDIRECT; both DNAT+REDIRECT fail → full rollback"
dseed
echo "-j DNAT" > "$HNC_TEST_DIR/fail.4"
out_redir=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1)
Lg_redir=$(L)
dseed
printf '%s\n%s\n' "-j DNAT" "-j REDIRECT" > "$HNC_TEST_DIR/fail.4"
out=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1)
Lg=$(L)
[ "$out_redir" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=0" ] \
  && echo "$Lg_redir" | grep -q -- "^4 -t nat -A HNC_DNSTK -i wlan2 -d 192.168.43.1 -p udp --dport 53 -j REDIRECT --to-ports 15353$" \
  && [ "$out" = "DNSTK=error apply_failed" ] && ! echo "$Lg" | grep -q -- "-I PREROUTING" \
  && [ "$(echo "$Lg" | grep -c -- "^4 -t nat -X HNC_DNSTK$")" -ge 2 ] \
  && grep -q "apply FAILED" "$HNC_TEST_DIR/logs/service.log" && test_pass || test_fail "redir=$out_redir out=$out"

test_start "dns_takeover: IPv6 with ip6tables nat → DNAT each v6 addr to [addr]:port (or REDIRECT fallback)"
dseed
out=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1 '2408:1:2::1,fe80::1')
Lg=$(L)
echo "-j DNAT" > "$HNC_TEST_DIR/fail.6"
: > "$HNC_TEST_DIR/ipt.log"
out6r=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1 'fe80::1')
Lg6r=$(L)
[ "$out" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=4" ] \
  && echo "$Lg" | grep -q -- "^6 -t nat -A HNC_DNSTK -i wlan2 -d 2408:1:2::1 -p udp --dport 53 -j DNAT --to-destination \[2408:1:2::1\]:15353$" \
  && echo "$Lg" | grep -q -- "^6 -t filter -A HNC_DNSTK_IN -i wlan2 -p tcp --dport 15353 -j ACCEPT$" \
  && echo "$Lg" | grep -q -- "^6 -t nat -I PREROUTING 1 -j HNC_DNSTK$" \
  && [ "$out6r" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=2" ] \
  && echo "$Lg6r" | grep -q -- "^6 -t nat -A HNC_DNSTK -i wlan2 -d fe80::1 -p udp --dport 53 -j REDIRECT --to-ports 15353$" \
  && test_pass || test_fail "out=$out out6r=$out6r"

test_start "dns_takeover: IPv6 nat unavailable → v6=unsupported, v4 still on, v6 rolled back"
dseed
printf '%s\n' "-t nat -N HNC_DNSTK" > "$HNC_TEST_DIR/fail.6"
out=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1 '2408:1:2::1')
Lg=$(L)
o2=$(rm -f "$HNC_TEST_DIR/fail.6"; printf '%s\n%s\n' "-j DNAT" "-j REDIRECT" > "$HNC_TEST_DIR/fail.6"; : > "$HNC_TEST_DIR/ipt.log"; drun apply wlan2 15353 192.168.43.1 192.168.43.1 '2408:1:2::1')
[ "$out" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=unsupported" ] \
  && echo "$Lg" | grep -q -- "^4 -t nat -I PREROUTING 1 -j HNC_DNSTK$" \
  && ! echo "$Lg" | grep -q -- "^6 .* -A " \
  && [ "$o2" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=unsupported" ] \
  && ! grep -q -- "^6 -t nat -I PREROUTING" "$HNC_TEST_DIR/ipt.log" \
  && grep -q -- "^6 -t nat -X HNC_DNSTK$" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out o2=$o2"

test_start "dns_takeover: counters → present + DNAT/REDIRECT pkts (v4/v6), absent chain → present=false"
dseed
out0=$(drun counters)
drun apply wlan2 15353 192.168.43.1 192.168.43.1 2408:1:2::1 >/dev/null
cat > "$HNC_TEST_DIR/list.4" <<'EOF'
Chain HNC_DNSTK (1 references)
    pkts      bytes target     prot opt in     out     source               destination
      12      800 DNAT       udp  --  wlan2  *       0.0.0.0/0            192.168.43.1         udp dpt:53 to:192.168.43.1:15353
       3      180 REDIRECT   tcp  --  wlan2  *       0.0.0.0/0            192.168.43.1         tcp dpt:53 redir ports 15353
EOF
cat > "$HNC_TEST_DIR/list.6" <<'EOF'
Chain HNC_DNSTK (1 references)
    pkts      bytes target     prot opt in     out     source               destination
       5      400 DNAT       udp      wlan2  *       ::/0                 2408:1:2::1          udp dpt:53 to:[2408:1:2::1]:15353
EOF
out=$(drun counters)
[ "$out0" = '{"present":false,"pkts":0,"v6_present":false,"pkts_v6":0}' ] \
  && [ "$out" = '{"present":true,"pkts":15,"v6_present":true,"pkts_v6":5}' ] && test_pass || test_fail "out0=$out0 out=$out"

test_start "dns_takeover: transparent proxy (BOX_EXTERNAL/CLASH/SING/TPROXY) port 53 → DNSTK=yield_tproxy unless --force"
dseed
cat > "$HNC_TEST_DIR/save.4.mangle" <<'EOF'
-P PREROUTING ACCEPT
-N BOX_EXTERNAL
-A PREROUTING -j BOX_EXTERNAL
-A BOX_EXTERNAL -p udp -m udp --dport 53 -j TPROXY --on-port 7893 --tproxy-mark 0x1/0x1
EOF
out_yield=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1)
Lg_yield=$(L)
: > "$HNC_TEST_DIR/ipt.log"
out_force=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1 '' --force)
cat > "$HNC_TEST_DIR/save.4.mangle" <<'EOF'
-P PREROUTING ACCEPT
-N CLASH_EXTERNAL
-A PREROUTING -j CLASH_EXTERNAL
-A CLASH_EXTERNAL -p tcp -m tcp --dport 443 -j TPROXY --on-port 7893
EOF
: > "$HNC_TEST_DIR/ipt.log"
out_non53=$(drun apply wlan2 15353 192.168.43.1 192.168.43.1)
[ "$out_yield" = "DNSTK=yield_tproxy" ] \
  && ! echo "$Lg_yield" | grep -q -- "-I PREROUTING" \
  && [ "$out_force" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=0" ] \
  && [ "$out_non53" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=0" ] \
  && test_pass || test_fail "yield=$out_yield force=$out_force non53=$out_non53"

test_start "dns_takeover: cleanup.sh and watchdog (httpd dead) call remove"
# v5.26 T1: shell ensure_httpd_running 已删, httpd 死亡时的 remove 由 Go 看门狗
# ensureDaemonRunning 执行(原 watchdog.sh 两处调用点合并为 Go 一处)。
grep -q 'dns_takeover.sh" remove' "$HNC_REPO_ROOT/bin/cleanup.sh" \
  && grep -q 'dns_takeover.sh", "remove' "$HNC_REPO_ROOT/src/dpid/cmd/hnc_watchdog/main.go" && test_pass || test_fail "remove hook missing"

test_start "dns_takeover: failed rule readback is unknown, not zero or removed"
dseed
drun apply wlan2 15353 192.168.43.1 192.168.43.1 >/dev/null
echo "-nvxL" >"$HNC_TEST_DIR/fail.4"
badcount=$(drun_raw counters); count_rc=$?
echo "-t nat -S" >"$HNC_TEST_DIR/fail.4"
badremove=$(drun_raw remove); remove_rc=$?
[ "$count_rc" -ne 0 ] && [ "$remove_rc" -ne 0 ] && [ "$badremove" != "DNSTK=off" ] &&
  grep -q -- "-A PREROUTING -j HNC_DNSTK" "$HNC_TEST_DIR/rules.4.nat" &&
  test_pass || test_fail "count=$badcount/$count_rc remove=$badremove/$remove_rc"

test_start "dns_takeover: successful exit without hook never publishes active, partial family rolled back"
dseed
echo "-I PREROUTING" >"$HNC_TEST_DIR/noop.4"
bad=$(drun_raw apply wlan2 15353 192.168.43.1 192.168.43.1); rc=$?
[ "$rc" -ne 0 ] && [ "$bad" = "DNSTK=error apply_failed" ] &&
  ! grep -q HNC_DNSTK "$HNC_TEST_DIR"/rules.4.* && test_pass || test_fail "apply=$bad/$rc"

test_start "dns_takeover: undeleted hook keeps removal pending, next cleanup verifies absence"
dseed
drun apply wlan2 15353 192.168.43.1 192.168.43.1 >/dev/null
echo "-D PREROUTING" >"$HNC_TEST_DIR/fail.4"
bad=$(drun_raw remove); rc=$?
rm -f "$HNC_TEST_DIR/fail.4"
again=$(drun_raw remove); rc2=$?
[ "$rc" -ne 0 ] && [ "$bad" != "DNSTK=off" ] && [ "$rc2" = 0 ] && [ "$again" = "DNSTK=off" ] &&
  ! grep -q HNC_DNSTK "$HNC_TEST_DIR"/rules.4.* && test_pass || test_fail "remove=$bad/$rc retry=$again/$rc2"

test_start "dns_takeover: foreign content in a reserved chain is never flushed or overlaid"
dseed
printf '%s\n' '-N HNC_DNSTK' '-A HNC_DNSTK -i unrelated0 -p tcp --dport 443 -j ACCEPT' > "$HNC_TEST_DIR/rules.4.nat"
cp "$HNC_TEST_DIR/rules.4.nat" "$HNC_TEST_DIR/original"
bad=$(drun_raw apply wlan2 15353 192.168.43.1 192.168.43.1); rc=$?
bad2=$(drun_raw remove); rc2=$?
[ "$rc" -ne 0 ] && [ "$rc2" -ne 0 ] && cmp -s "$HNC_TEST_DIR/original" "$HNC_TEST_DIR/rules.4.nat" &&
  ! grep -q -- '^4 .* -F HNC_DNSTK' "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "apply=$bad remove=$bad2"

test_start "dns_takeover: deleted INPUT or NAT hooks are missing even with counters"
dseed
drun apply wlan2 15353 192.168.43.1 192.168.43.1 2408:1:2::1 >/dev/null
sed -i '/^-A INPUT /d' "$HNC_TEST_DIR/rules.4.filter"
sed -i '/^-A PREROUTING /d' "$HNC_TEST_DIR/rules.6.nat"
out=$(drun_raw counters); rc=$?
[ "$rc" = 0 ] && [ "$out" = '{"present":false,"pkts":0,"v6_present":false,"pkts_v6":0}' ] &&
  test_pass || test_fail "counters=$out/$rc"

test_start "dns_takeover: IPv6 probe failure cannot hide previous redirection"
dseed
drun apply wlan2 15353 192.168.43.1 192.168.43.1 2408:1:2::1 >/dev/null
echo "-t filter -L" >"$HNC_TEST_DIR/fail.6"
bad=$(drun_raw remove); rc=$?
rm "$HNC_TEST_DIR/fail.6"
again=$(drun_raw remove); rc2=$?
[ "$rc" -ne 0 ] && [ "$rc2" = 0 ] && [ "$again" = "DNSTK=off" ] &&
  ! grep -q HNC_DNSTK "$HNC_TEST_DIR"/rules.6.* && test_pass || test_fail "remove=$bad/$rc retry=$again/$rc2"

test_start "dns_takeover: counters validate requested gateway interface, listener port and destinations"
dseed
drun apply wlan2 15353 192.168.43.1 192.168.43.1 >/dev/null
good=$(drun_raw counters wlan2 15353 192.168.43.1 192.168.43.1)
wrongif=$(drun_raw counters wlan3 15353 192.168.43.1 192.168.43.1)
wrongport=$(drun_raw counters wlan2 15354 192.168.43.1 192.168.43.1)
wrongdst=$(drun_raw counters wlan2 15353 192.168.43.1 192.168.43.2)
echo "$good" | grep -q '"present":true' && echo "$wrongif" | grep -q '"present":false' &&
  [ "$wrongif" = "$wrongport" ] && [ "$wrongport" = "$wrongdst" ] && test_pass ||
  test_fail "good=$good wrongif=$wrongif wrongport=$wrongport wrongdst=$wrongdst"

test_start "dns_takeover: failing to create IPv6 INPUT keeps verified IPv4 and removes partial IPv6"
dseed
echo "-t filter -N HNC_DNSTK_IN" >"$HNC_TEST_DIR/fail.6"
out=$(drun_raw apply wlan2 15353 192.168.43.1 192.168.43.1 2408:1:2::1); rc=$?
[ "$rc" = 0 ] && [ "$out" = "DNSTK=on iface=wlan2 port=15353 rules=2 v6=unsupported" ] &&
  grep -q -- "-A PREROUTING -j HNC_DNSTK" "$HNC_TEST_DIR/rules.4.nat" &&
  ! grep -q HNC_DNSTK "$HNC_TEST_DIR"/rules.6.* && test_pass || test_fail "apply=$out/$rc"

test_start "dns_takeover: lock contention refuses to mutate both families"
dseed
mkdir -p "$HNC_TEST_DIR/dns_path"
printf '%s\n' '#!/bin/sh' 'exit 1' >"$HNC_TEST_DIR/dns_path/flock"
chmod 0700 "$HNC_TEST_DIR/dns_path/flock"
out=$(PATH="$HNC_TEST_DIR/dns_path:$PATH" drun_raw apply wlan2 15353 192.168.43.1 192.168.43.1); rc=$?
[ "$rc" -ne 0 ] && [ "$out" = "DNSTK=error lock_busy" ] && [ ! -s "$HNC_TEST_DIR/ipt.log" ] &&
  test_pass || test_fail "apply=$out/$rc"

test_start "dns_takeover: canonical -S names, host masks, protocol match modules and mixed DNAT/REDIRECT"
dseed
cat > "$HNC_TEST_DIR/rules.4.nat" <<'EOF4'
-N HNC_DNSTK
-A PREROUTING -j HNC_DNSTK
-A HNC_DNSTK -d 192.168.43.1/32 -i wlan2 -p udp -m udp --dport 53 -j DNAT --to-destination 192.168.43.1:15353
-A HNC_DNSTK -d 192.168.43.1/32 -i wlan2 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 15353
EOF4
cat > "$HNC_TEST_DIR/rules.6.nat" <<'EOF6'
-N HNC_DNSTK
-A PREROUTING -j HNC_DNSTK
-A HNC_DNSTK -d 2408:1:2::1/128 -i wlan2 -p tcp -m tcp --dport 53 -j DNAT --to-destination [2408:1:2::1]:15353
-A HNC_DNSTK -d 2408:1:2::1/128 -i wlan2 -p udp -m udp --dport 53 -j REDIRECT --to-ports 15353
EOF6
for family in 4 6; do
    cat > "$HNC_TEST_DIR/rules.$family.filter" <<'EOF_FILTER'
-N HNC_DNSTK_IN
-A INPUT -j HNC_DNSTK_IN
-A HNC_DNSTK_IN -i wlan2 -p udp -m udp --dport 15353 -j ACCEPT
-A HNC_DNSTK_IN -i wlan2 -p tcp -m tcp --dport 15353 -j ACCEPT
EOF_FILTER
done
out=$(drun_raw counters wlan2 15353 192.168.43.1 192.168.43.1 2408:1:2::1); rc=$?
[ "$rc" = 0 ] && [ "$out" = '{"present":true,"pkts":0,"v6_present":true,"pkts_v6":0}' ] &&
  test_pass || test_fail "counters=$out/$rc"

test_start "dns_takeover: independent references to HNC chains must survive and prevent teardown"
dseed
drun apply wlan2 15353 192.168.43.1 192.168.43.1 >/dev/null
echo "-A FOREIGN -j HNC_DNSTK" >> "$HNC_TEST_DIR/rules.4.nat"
cp "$HNC_TEST_DIR/rules.4.nat" "$HNC_TEST_DIR/original"
out=$(drun_raw remove); rc=$?
[ "$rc" -ne 0 ] && cmp -s "$HNC_TEST_DIR/original" "$HNC_TEST_DIR/rules.4.nat" &&
  test_pass || test_fail "remove=$out/$rc"
