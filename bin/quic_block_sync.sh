#!/system/bin/sh
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH:/data/local/hnc/bin
# quic_block_sync.sh — v5.40.0 双栈「强制 QUIC 回落 TCP」全局开关 (IPv4 + IPv6)
#
# 做法: 独立链 HNC_QUIC 挂在双栈 filter/FORWARD 第 1 位:
#   - IPv4: -i <iface> -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable (缺 xt_REJECT 回退 DROP)
#   - IPv6: -i <iface> -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable (缺 ip6t_REJECT 回退 DROP)
# 输出契约(末行): QUIC_BLOCK=off | QUIC_BLOCK=pending | QUIC_BLOCK=on iface=<iface>

HNC_DIR=${HNC_DIR:-/data/local/hnc}
if [ -f "$HNC_DIR/bin/hnc_env.sh" ]; then
    . "$HNC_DIR/bin/hnc_env.sh"
elif [ -f "${0%/*}/hnc_env.sh" ]; then
    . "${0%/*}/hnc_env.sh"
fi
IPT=${HNC_IPT:-"iptables -w 2"}
IP6T=${HNC_IP6T:-"ip6tables -w 2"}

. "$HNC_DIR/bin/hnc_filter_verify.sh" || exit 14
hncf_probe_wait
mode=$(hncf_enabled quic_block) || { echo "QUIC_BLOCK=invalid_config"; exit 14; }
iface=${HNC_WL_IFACE:-}
if [ -z "$iface" ]; then
    case "$(cat "$HNC_DIR/run/hnc_state" 2>/dev/null)" in
        ACTIVE:*)
            iface=$(cat "$HNC_DIR/run/hnc_state" 2>/dev/null)
            iface=${iface#ACTIVE:}
            iface=$(printf '%s' "$iface" | tr -d ' \r\n')
            ;;
    esac
fi
case "$iface" in *[!A-Za-z0-9_.-]*) iface="" ;; esac

on=0
if [ "$mode" = true ] && [ -n "$iface" ]; then on=1; fi
hncf_simple HNC_QUIC "$iface" "$on"
rc=$?
case "$rc" in
    0) ;;
    8) echo 'QUIC_BLOCK=partial ipv6_filter=unsupported'; exit 8 ;;
    *) echo "QUIC_BLOCK=unverified rc=$rc"; exit "$rc" ;;
esac
if [ "$mode" != true ]; then
    echo "QUIC_BLOCK=off"
elif [ -z "$iface" ]; then
    echo "QUIC_BLOCK=pending"
else
    echo "QUIC_BLOCK=on iface=$iface"
fi
