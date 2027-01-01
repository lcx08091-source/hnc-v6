#!/system/bin/sh
# v5.16: connblock_sync.sh —— 按设备封锁域名/IP(REJECT, 只拦该 MAC)

CSCRIPT="$HNC_REPO_ROOT/bin/connblock_sync.sh"

. "$HNC_REPO_ROOT/test/helpers/iptables_mock.sh"
cseed() {
    mkdir -p "$HNC_TEST_DIR/data" "$HNC_TEST_DIR/run" "$HNC_TEST_DIR/logs" "$HNC_TEST_DIR/stub"
    install_iptables_mock "$HNC_TEST_DIR/stub"
    : > "$HNC_TEST_DIR/ipt.log"
    : > "$HNC_TEST_DIR/ip6t.log"
}
cstale() {
    cat > "$HNC_TEST_DIR/run/iptables.filter" <<'OLD'
-P FORWARD ACCEPT
-P INPUT ACCEPT
-N HNC_CONNBLK
-N HNC_CONNBLK_DNS
-A FORWARD -j HNC_CONNBLK
-A FORWARD -j HNC_CONNBLK_DNS
-A INPUT -j HNC_CONNBLK_DNS
OLD
}
crun() {
    HNC_IPT="$HNC_TEST_DIR/stub/iptables" HNC_IP6T="$HNC_TEST_DIR/stub/ip6tables" \
        HNC_DIR="$HNC_TEST_DIR" sh "$CSCRIPT" "$@" 2>/dev/null | tail -1
}

test_start "connblock: empty flat → chain removed"
cseed
cstale
: > "$HNC_TEST_DIR/run/conn_blocks.flat"
out=$(crun)
[ "$out" = "CONN_BLOCK=off" ] && grep -q -- "-X HNC_CONNBLK" "$HNC_TEST_DIR/ipt.log" && ! grep -q REJECT "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out"

test_start "connblock: per-MAC REJECT rules, linked first in FORWARD"
cseed
printf 'aa:bb:cc:00:00:01 1.2.3.4\naa:bb:cc:00:00:01 5.6.7.8\n' > "$HNC_TEST_DIR/run/conn_blocks.flat"
out=$(crun)
[ "$out" = "CONN_BLOCK=on rules=2" ] \
  && grep -q -- "-A HNC_CONNBLK -m mac --mac-source aa:bb:cc:00:00:01 -d 1.2.3.4 -j REJECT" "$HNC_TEST_DIR/ipt.log" \
  && grep -q -- "-I FORWARD 1 -j HNC_CONNBLK" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out"

test_start "connblock: malformed / injection lines are skipped"
cseed
printf 'aa:bb:cc:00:00:01 1.2.3.4;reboot\nnot-a-mac 1.2.3.4\naa:bb:cc:00:00:01 $(id)\naa:bb:cc:00:00:02 9.9.9.9\n' > "$HNC_TEST_DIR/run/conn_blocks.flat"
out=$(crun)
[ "$out" = "CONN_BLOCK=on rules=1" ] && ! grep -q "reboot\|(id)\|not-a-mac" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out"

# ── v5.18 DNS 层(xt_string qname 后缀匹配)──────────────────────────
test_start "connblock dns: qname wire-format suffix rules for udp+tcp 53, linked in INPUT+FORWARD"
cseed
printf 'aa:bb:cc:00:00:01 1.2.3.4\n' > "$HNC_TEST_DIR/run/conn_blocks.flat"
printf 'aa:bb:cc:00:00:01 google.com\n' > "$HNC_TEST_DIR/run/conn_blocks.dns"
out=$(crun)
L="$HNC_TEST_DIR/ipt.log"
[ "$out" = "CONN_BLOCK=on rules=1 dns=1 dns_layer=1" ] \
  && grep -q -- "-A HNC_CONNBLK_DNS -m mac --mac-source aa:bb:cc:00:00:01 -p udp --dport 53 -m string --algo bm --icase --hex-string |06|google|03|com|00| -j DROP" "$L" \
  && grep -q -- "-A HNC_CONNBLK_DNS -m mac --mac-source aa:bb:cc:00:00:01 -p tcp --dport 53 -m string --algo bm --icase --hex-string |06|google|03|com|00| -j DROP" "$L" \
  && grep -q -- "-I INPUT 1 -j HNC_CONNBLK_DNS" "$L" && grep -q -- "-I FORWARD 1 -j HNC_CONNBLK_DNS" "$L" \
  && grep -q -- "-I FORWARD 1 -j HNC_CONNBLK$" "$L" \
  && grep -q '"dns_layer":true' "$HNC_TEST_DIR/run/connblock_caps.json" && test_pass || test_fail "out=$out"

test_start "connblock dns: DoT tcp/853 rejected once per device with domain blocks"
cseed
: > "$HNC_TEST_DIR/run/conn_blocks.flat"
printf 'aa:bb:cc:00:00:01 a.example.com\naa:bb:cc:00:00:01 b.example.org\naa:bb:cc:00:00:02 x-y.cn\n' > "$HNC_TEST_DIR/run/conn_blocks.dns"
out=$(crun)
c1=$(grep -c -- "--mac-source aa:bb:cc:00:00:01 -p tcp --dport 853 -j REJECT --reject-with tcp-reset" "$HNC_TEST_DIR/ipt.log")
c2=$(grep -c -- "--mac-source aa:bb:cc:00:00:02 -p tcp --dport 853 -j REJECT" "$HNC_TEST_DIR/ipt.log")
c6_1=$(grep -c -- "--mac-source aa:bb:cc:00:00:01 -p tcp --dport 853 -j REJECT --reject-with tcp-reset" "$HNC_TEST_DIR/ip6t.log")
c6_2=$(grep -c -- "--mac-source aa:bb:cc:00:00:02 -p tcp --dport 853 -j REJECT" "$HNC_TEST_DIR/ip6t.log")
[ "$out" = "CONN_BLOCK=on rules=0 dns=3 dns_layer=1" ] && [ "$c1" = 1 ] && [ "$c2" = 1 ] && [ "$c6_1" = 1 ] && [ "$c6_2" = 1 ] \
  && grep -q -- "|01|a|07|example|03|com|00|" "$HNC_TEST_DIR/ipt.log" \
  && grep -q -- "|03|x-y|02|cn|00|" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out c1=$c1 c2=$c2 c6_1=$c6_1 c6_2=$c6_2"

test_start "connblock dns: malformed domains / macs skipped (no injection)"
cseed
: > "$HNC_TEST_DIR/run/conn_blocks.flat"
printf 'aa:bb:cc:00:00:01 bad;reboot.com\naa:bb:cc:00:00:01 ..com\nnot-a-mac ok.com\naa:bb:cc:00:00:01 $(id).com\naa:bb:cc:00:00:01 Good.COM\n' > "$HNC_TEST_DIR/run/conn_blocks.dns"
out=$(crun)
[ "$out" = "CONN_BLOCK=on rules=0 dns=1 dns_layer=1" ] && ! grep -q "reboot\|(id)\|not-a-mac\||02|ok|" "$HNC_TEST_DIR/ipt.log" \
  && grep -q -- "|04|good|03|com|00|" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out"

test_start "connblock dns: no xt_string → IP layer only, capability recorded unavailable"
cseed
echo 'missing -m string' > "$HNC_TEST_DIR/ipt.fault"
printf 'aa:bb:cc:00:00:01 1.2.3.4\n' > "$HNC_TEST_DIR/run/conn_blocks.flat"
printf 'aa:bb:cc:00:00:01 google.com\n' > "$HNC_TEST_DIR/run/conn_blocks.dns"
out=$(crun)
[ "$out" = "CONN_BLOCK=on rules=1 dns=0 dns_layer=0" ] \
  && grep -q '"dns_layer":false' "$HNC_TEST_DIR/run/connblock_caps.json" \
  && ! grep -q -- "-A HNC_CONNBLK_DNS" "$HNC_TEST_DIR/ipt.log" \
  && grep -q -- "-d 1.2.3.4 -j REJECT" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out"

test_start "connblock dns: cached capability reused (no re-probe), teardown removes DNS chain from INPUT/FORWARD"
cseed
cstale
printf '{"dns_layer":true,"dns_layer_v6":false,"checked":%s}\n' "$(date +%s)" > "$HNC_TEST_DIR/run/connblock_caps.json"
: > "$HNC_TEST_DIR/run/conn_blocks.flat"
printf 'aa:bb:cc:00:00:01 google.com\n' > "$HNC_TEST_DIR/run/conn_blocks.dns"
out=$(crun)
[ "$out" = "CONN_BLOCK=on rules=0 dns=1 dns_layer=1" ] && ! grep -q HNC_CBPROBE "$HNC_TEST_DIR/ipt.log" \
  && grep -q -- "-D INPUT -j HNC_CONNBLK_DNS" "$HNC_TEST_DIR/ipt.log" && grep -q -- "-X HNC_CONNBLK_DNS" "$HNC_TEST_DIR/ipt.log" \
  && test_pass || test_fail "out=$out"

test_start "connblock dns: both lists empty → off"
cseed
cstale
: > "$HNC_TEST_DIR/run/conn_blocks.flat"
: > "$HNC_TEST_DIR/run/conn_blocks.dns"
out=$(crun)
[ "$out" = "CONN_BLOCK=off" ] && grep -q -- "-X HNC_CONNBLK_DNS" "$HNC_TEST_DIR/ipt.log" && test_pass || test_fail "out=$out"

test_start "连接封锁：双栈保留子域例外，精确域名限定在 DNS 问题区起点"
cseed
: > "$HNC_TEST_DIR/run/conn_blocks.flat"
cat > "$HNC_TEST_DIR/run/conn_blocks.dns" <<'LIST'
except-exact aa:bb:cc:00:00:01 one.parent.example
except aa:bb:cc:00:00:01 api.parent.example
exact aa:bb:cc:00:00:01 root.example
aa:bb:cc:00:00:01 parent.example
LIST
out=$(crun)
cb_check_domain_types() {
    awk '
        /-A HNC_CONNBLK_DNS/ && /--dport 53 / {
            if ($0 ~ /--hex-string [|]04[|]root/) bad=1
            if ($0 ~ /--hex-string [|]000100000000000[01]04[|]root[|]07[|]example[|]00[|] -j DROP/) exact++
            if ($0 ~ /--hex-string [|]000100000000000[01]03[|]one[|]06[|]parent[|]07[|]example[|]00[|] -j RETURN/) exact_allow++
            if ($0 ~ /--hex-string [|]03[|]api[|]06[|]parent[|]07[|]example[|]00[|] -j RETURN/) allow++
            if ($0 ~ /--hex-string [|]06[|]parent[|]07[|]example[|]00[|] -j DROP/) {
                if (allow!=2 || exact_allow!=4) bad=1
                parent++
            }
        }
        END {exit (bad || parent!=2 || allow!=2 || exact!=4 || exact_allow!=4)}
    ' "$1"
}
[ "$out" = "CONN_BLOCK=on rules=0 dns=4 dns_layer=1" ] &&
    cb_check_domain_types "$HNC_TEST_DIR/ipt.log" && cb_check_domain_types "$HNC_TEST_DIR/ip6t.log" &&
    test_pass || test_fail "out=$out"

test_start "连接封锁：例外缺失域名时保留旧表并反馈失败"
cseed
cstale
: > "$HNC_TEST_DIR/run/conn_blocks.flat"
printf 'except aa:bb:cc:00:00:01\naa:bb:cc:00:00:01 parent.example\n' > "$HNC_TEST_DIR/run/conn_blocks.dns"
out=$(crun)
[ "$out" = "CONN_BLOCK=unverified rc=14" ] &&
    ! grep -q -- "-A HNC_CONNBLK_DNS" "$HNC_TEST_DIR/ipt.log" &&
    ! grep -q -- "-A HNC_CONNBLK_DNS" "$HNC_TEST_DIR/ip6t.log" &&
    test_pass || test_fail "out=$out"
