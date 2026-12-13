#!/system/bin/sh
# 接口只定义函数。cleanup.sh 和 iptables_manager.sh 共享清理计划，不解释 -S 的命令文本。

# hnc_ipt_cleanup_plan <mangle|filter|nat> <managed|rules|stop|...>
# managed 为单独清理转发管理器。完整清理比它多处理独立策略引擎和本机持久规则。
hnc_ipt_cleanup_plan() {
    awk -v table="$1" -v mode="$2" '
        BEGIN {
            if (table=="mangle") list="HNC_PREROUTE_GUARD HNC_V6_EXPRESS HNC_V6_LEASH HNC_TUN_GUARD HNC_RESTORE HNC_MARK HNC_STATS HNC_TCPMSS HNC_APP_LIMIT HNC_APP_LIMIT_UP HNC_APP_LIMIT_DOWN HNC_APP_QOS_MARK HNC_APP_QOS HNC_APP_QOS_IP HNC_SAVE HNC_EGRESS_FIX"
            if (table=="filter") {
                list="HNC_SCALPEL HNC_ISOLATE HNC_CTRL HNC_WHITELIST HNC_QUIC HNC_QUIC_APPLIM HNC_V6_EXPRESS HNC_V6_LEASH"
                if (mode!="managed") {
                    list=list " HNC_CONNBLK HNC_CONNBLK_DNS HNC_ENCDNS HNC_ENCDNS_STRICT HNC_ENCDNS_DOT HNC_DNSTK_IN"
                    if (mode!="rules") list=list " HNC_SCALPEL_HOST HNC_SELF_UID HNC_SELF_DNS HNC_WEBUI"
                }
            }
            if (table=="nat" && mode!="managed") list="HNC_DNSTK"
            n=split(list,names," ")
            for (i=1;i<=n;i++) allowed[names[i]]=1
        }
        function owned(c) { return c in allowed || (table=="mangle" && c~/^HNC_AL_C[0-9]+$/) }
        function builtin(c) { return c~/^(INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)$/ }
        $1=="-P" && builtin($2) && $3~/^(ACCEPT|DROP)$/ {policy=1}
        $1=="-N" && NF==2 && owned($2) {defined[$2]=1}
        $1=="-A" && !owned($2) {
            for (i=3;i<NF;i++) {
                if ($i!~/^-[jg]$/ || !owned($(i+1))) continue
                # 不能销毁仍被外部链引用或仅由带条件跳转持有的目标链。
                if (!builtin($2) || NF!=4 || (mode=="managed" && $2~/^(INPUT|OUTPUT)$/)) unsafe=1
                else print "unlink",$2,$3,$4
            }
        }
        END {
            if (!policy || unsafe || !list) exit 2
            for (c in defined) print "flush",c
            for (c in defined) print "drop",c
        }'
}
