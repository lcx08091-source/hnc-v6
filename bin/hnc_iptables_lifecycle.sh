#!/system/bin/sh
# 接口只定义函数。cleanup.sh 和 iptables_manager.sh 共享清理计划，不解释 -S 的命令文本。

# VPN 共存的两条 mangle 链和策略路由由 hnc_httpd 按启动代次、入口和内容一并清理。
# hnc_ipt_cleanup_plan <mangle|filter|nat> <managed|rules|stop|...>
# managed 为单独清理转发管理器。完整清理比它多处理独立策略引擎和本机持久规则。
hnc_ipt_cleanup_plan() {
    awk -v table="$1" -v mode="$2" '
        BEGIN {
            if (table=="mangle") list="HNC_PREROUTE_GUARD HNC_V6_EXPRESS HNC_V6_LEASH HNC_RESTORE HNC_MARK HNC_STATS HNC_TCPMSS HNC_APP_LIMIT HNC_APP_LIMIT_UP HNC_APP_LIMIT_DOWN HNC_APP_QOS_MARK HNC_APP_QOS HNC_APP_QOS_IP HNC_SAVE HNC_EGRESS_FIX"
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

# 以下函数由 iptables_manager.sh 持有 gate 和统计锁后调用。
# 单次 xtables 调用也有限时。只接受有秒数的锁参数，避免旧版 -w 永久等待。
_hncip_run() {
    local cmd="$1" table="$2"
    shift 2
    cmd=${cmd% -w}
    # 升级前的调用者没有预置计时器，仍需保留单次命令限时。
    [ "${_HC_TIMEOUT+x}" = x ] || _HC_TIMEOUT=$(command -v timeout 2>/dev/null) || _HC_TIMEOUT=""
    if [ -n "$_HC_TIMEOUT" ]; then
        # shellcheck disable=SC2086
        "$_HC_TIMEOUT" 5 $cmd -t "$table" "$@"
    else
        # shellcheck disable=SC2086
        $cmd -t "$table" "$@"
    fi
}

_hncip_read() {
    local bin="$1" table="$2" file="$3" err rc=0
    _hncip_run "$bin" "$table" -S > "$file" 2> "$_HC_TMP/stderr" || rc=$?
    if [ "$rc" != 0 ]; then
        err=$(head -c 240 "$_HC_TMP/stderr" 2>/dev/null)
        log "$bin $table read rc=$rc $err"
        case "$err" in
            *"Table does not exist"*|*"table does not exist"*|*"Address family not supported"*) return 3 ;;
        esac
        return 1
    fi
    # -S 返回 0 但空输出、缺内建策略或出现截断记录，均不能当作无规则。
    awk '
        $1=="-P" && $2=="FORWARD" && $3~/^(ACCEPT|DROP)$/ {policy=1}
        $1=="-A" && NF<2 {bad=1}
        $1=="-N" && NF!=2 {bad=1}
        END {exit !(policy && !bad)}
    ' "$file" || { log "$bin $table invalid -S response"; return 1; }
}

_hncip_probe() {
    local stack table bin file rc
    for stack in v4 v6; do
        bin=$IPT
        [ "$stack" = v4 ] || bin=$IP6T
        if ! command -v "${bin%% *}" >/dev/null 2>&1; then
            if [ "$stack" = v6 ] && [ ! -d /proc/sys/net/ipv6 ]; then
                log "ip6tables unavailable: kernel has no IPv6"
                continue
            fi
            log "$stack missing firewall tool"
            return 1
        fi
        for table in mangle filter; do
            file="$_HC_TMP/$stack.$table"
            rc=0
            _hncip_read "$bin" "$table" "$file" || rc=$?
            if [ "$rc" != 0 ]; then
                if [ "$rc" = 3 ] && [ "$stack" = v6 ]; then
                    rm -f "$file"
                    log "$stack $table unsupported"
                    continue
                fi
                return 1
            fi
            # 同一校验也阻止初始化时刷新仍被外部规则引用的链。
            hnc_ipt_cleanup_plan "$table" managed < "$file" > "$file.cleanup" ||
                { log "$stack $table ambiguous ownership"; return 1; }
        done
    done
}

_hncip_cleanup_table() {
    local cmd=$1 table=$2 file=$3 op parent jump child after
    [ -s "$file.cleanup" ] || return 0
    while read -r op parent jump child; do
        case "$op" in
            unlink) set -- -D "$parent" "$jump" "$child" ;;
            flush)  set -- -F "$parent" ;;
            drop)   set -- -X "$parent" ;;
            *) return 1 ;;
        esac
        _hncip_run "$cmd" "$table" "$@" >/dev/null 2>&1 ||
            log "$cmd $table $op $parent failed, verifying remaining resources"
    done < "$file.cleanup"
    _hncip_read "$cmd" "$table" "$file.after" || return 1
    after=$(hnc_ipt_cleanup_plan "$table" managed < "$file.after") || return 1
    [ -z "$after" ] || { log "$cmd $table cleanup incomplete"; return 1; }
}

_hncip_chain() {
    local bin=$1 table=$2 file=$3 chain=$4
    grep -qx -- "-N $chain" "$file" && return 0
    _hncip_run "$bin" "$table" -N "$chain" || return 1
    printf '%s %s %s\n' "$_HC_STACK" "$table" "$chain" >> "$_HC_TMP/created" || return 1
}

# 失败时只重建本轮移动过的无条件入口。不重放外部规则、现有动态链或失效的 IP 策略。
_hncip_restore_plan() {
    local file=$1 current=$2
    [ -s "$file.links" ] || return 0
    awk -v changes="$file.links" -v prior="$file" '
        FILENAME==changes {touched[$2,$3]=1; next}
        $1=="-A" {
            p=$2; index_in_chain=++pos[FILENAME,p]
            if (NF!=4 || $3!="-j" || !((p,$4) in touched)) next
            if (FILENAME==prior) {
                before[++old]=p " " $4 " " index_in_chain
                next
            }
            after[++now]=p " " $4 " " index_in_chain
            remove[now]=p " " $4
        }
        END {
            different=(old!=now)
            for (i=1;i<=old;i++) if (before[i]!=after[i]) different=1
            if (!different) exit
            for (i=1;i<=now;i++) print "del",remove[i]
            for (i=1;i<=old;i++) print "insert",before[i]
        }' "$file.links" "$file" "$current"
}

_hncip_rollback_table() {
    local cmd=$1 table=$2 file=$3 op parent chain pos pending
    awk -v stack="$_HC_STACK" -v table="$table" '$1==stack && $2==table {print $3}' \
        "$_HC_TMP/created" > "$file.created" || return 1
    [ -s "$file.links" ] || [ -s "$file.created" ] || return 0
    _hncip_read "$cmd" "$table" "$file.rollback" &&
        hnc_ipt_cleanup_plan "$table" managed < "$file.rollback" >/dev/null &&
        _hncip_restore_plan "$file" "$file.rollback" > "$file.restore" || return 1
    while read -r op parent chain pos; do
        case "$op" in
            del) set -- -D "$parent" -j "$chain" ;;
            insert) set -- -I "$parent" "$pos" -j "$chain" ;;
            *) return 1 ;;
        esac
        _hncip_run "$cmd" "$table" "$@" >/dev/null 2>&1 ||
            log "rollback $table $op $parent failed, verifying remaining links"
    done < "$file.restore"
    while read -r chain; do
        _hncip_run "$cmd" "$table" -F "$chain" >/dev/null 2>&1 &&
            _hncip_run "$cmd" "$table" -X "$chain" >/dev/null 2>&1 ||
            log "rollback $table $chain failed, verifying remaining chains"
    done < "$file.created"
    _hncip_read "$cmd" "$table" "$file.rollback" || return 1
    pending=$(_hncip_restore_plan "$file" "$file.rollback") || return 1
    [ -z "$pending" ] || return 1
    awk -v created="$file.created" '
        FILENAME==created {newchain[$1]=1; next}
        $1=="-N" && ($2 in newchain) {exit 1}
    ' "$file.created" "$file.rollback"
}

_hncip_rollback() {
    local cmd table file failed=0
    for _HC_STACK in v4 v6; do
        cmd=$IPT; [ "$_HC_STACK" = v4 ] || cmd=$IP6T
        for table in mangle filter; do
            file="$_HC_TMP/$_HC_STACK.$table"
            [ ! -e "$file" ] || _hncip_rollback_table "$cmd" "$table" "$file" || failed=1
        done
    done
    if [ "$failed" = 0 ]; then log "init rollback verified for new chains and moved links"
    else log "init rollback incomplete, retry required"; fi
}

_hncip_static() {
    local cmd=$1 chain=$2 op=$3 iface
    case "$chain" in
        HNC_PREROUTE_GUARD)
            _hncip_run "$cmd" mangle "$op" "$chain" -m mark --mark 0x00800000/0x00800000 \
                -j MARK --set-xmark 0x0/0xffff0000 ;;
        HNC_RESTORE)
            _hncip_run "$cmd" mangle "$op" "$chain" -m connmark ! --mark "0x0/$CONNMARK_MASK" \
                -j CONNMARK --restore-mark --nfmask "$CONNMARK_MASK" --ctmask "$CONNMARK_MASK" || return 1
            # 连接只保留设备和三档归属。最后一条应用规则撤回后也不能恢复旧槽位。
            _hncip_run "$cmd" mangle "$op" "$chain" -m mark --mark 0x00800000/0x00800000 \
                -j MARK --set-xmark 0x0/0xfc000000 ;;
        HNC_SAVE)
            _hncip_run "$cmd" mangle "$op" "$chain" -m mark ! --mark "0x0/$CONNMARK_MASK" \
                -j CONNMARK --save-mark --nfmask "$CONNMARK_MASK" --ctmask "$CONNMARK_MASK" ;;
        HNC_EGRESS_FIX)
            for iface in ccmni+ sipa_eth+ seth_+ gti+ wwan+ v4-+ clat+ tun+ wg+ tailscale+ utun+ sing_tun+ Meta; do
                _hncip_run "$cmd" mangle "$op" "$chain" -o "$iface" -j RETURN || return $?
            done
            _hncip_run "$cmd" mangle "$op" "$chain" ! -o rmnet+ -m connmark --mark 0x00800000/0x00800000 \
                -j CONNMARK --restore-mark --nfmask "$CONNMARK_MASK" --ctmask "$CONNMARK_MASK" ;;
        HNC_TCPMSS)
            _hncip_run "$cmd" mangle "$op" "$chain" -p tcp --tcp-flags SYN,RST SYN \
                -j TCPMSS --clamp-mss-to-pmtu ;;
        *) return 1 ;;
    esac
}

_hncip_static_ready() {
    local file=$1 chain=$2
    awk -v c="$chain" '
        $1=="-A" && $2==c {n++; last=($3=="!" && $4=="-o" && $5=="rmnet+"); reset=($(NF-1)=="--set-xmark")}
        END {exit !(c=="HNC_EGRESS_FIX" ? n==14 && last : c=="HNC_RESTORE" ? n==2 && reset : n==1)}
    ' "$file"
}

_hncip_prepare_mangle() {
    local cmd=$1 file=$2 chain rc err
    _HC_MSS=0
    for chain in HNC_MARK HNC_STATS; do
        _hncip_chain "$cmd" mangle "$file" "$chain" || return 1
    done
    for chain in HNC_PREROUTE_GUARD HNC_RESTORE HNC_SAVE HNC_EGRESS_FIX HNC_TCPMSS; do
        _hncip_chain "$cmd" mangle "$file" "$chain" || return 1
        if grep -q -- "^-A $chain " "$file"; then
            rc=0
            _hncip_static "$cmd" "$chain" -C 2>/dev/null || rc=$?
            if [ "$rc" = 0 ] && _hncip_static_ready "$file" "$chain"; then
                [ "$chain" != HNC_TCPMSS ] || _HC_MSS=1
                continue
            fi
            # 参数/权限错误与缺少条目不同，不能因此清空旧规则。
            [ "$rc" -le 1 ] || return 1
            _hncip_run "$cmd" mangle -F "$chain" || return 1
        fi
        rc=0
        _hncip_static "$cmd" "$chain" -A 2> "$_HC_TMP/stderr" || rc=$?
        if [ "$rc" != 0 ]; then
            err=$(head -c 240 "$_HC_TMP/stderr" 2>/dev/null)
            log "$cmd $chain apply rc=$rc $err"
            if [ "$chain" = HNC_TCPMSS ]; then
                case "$err" in
                    *"No chain/target/match"*|*"Couldn't load target"*|*"not supported"*|*"does not exist"*)
                        # TCPMSS 非必需。保持空链供后续能力恢复，切断其入口。
                        continue ;;
                esac
            fi
            return 1
        fi
        _hncip_static "$cmd" "$chain" -C || return 1
        [ "$chain" != HNC_TCPMSS ] || _HC_MSS=1
    done
}

# 为每个内建链生成最小范围的改动。不使用行号删除，也不把带参数跳转当作 HNC 的无条件入口。
_hncip_link_plan() {
    awk -v table="$1" -v mss="$2" '
        function remove_all(parent,c, n) {
            n=seen[parent,c]
            while (n-->0) print "del",parent,c
        }
        function insert(parent,c,pos) { print "insert",parent,c,pos }
        $1=="-A" {
            p=$2; idx[p]++
            if (NF!=4 || $3!="-j") next
            c=$4; seen[p,c]++; at[p,c]=idx[p]
            if (p=="FORWARD" && c~/^(HNC_SCALPEL|HNC_ISOLATE)$/) pred=idx[p]-seen[p,"HNC_CTRL"]-seen[p,"HNC_WHITELIST"]
            if (p=="POSTROUTING" && c~/^(HNC_APP_LIMIT_DOWN|HNC_APP_QOS)$/)
                app=idx[p]-seen[p,"HNC_SAVE"]-seen[p,"HNC_EGRESS_FIX"]
        }
        END {
            f="FORWARD"
            if (table=="filter") {
                ctrl="HNC_CTRL"; wl="HNC_WHITELIST"
                if (seen[f,ctrl]!=1 || seen[f,wl]!=1 || at[f,ctrl]!=pred+1 || at[f,wl]!=pred+2) {
                    remove_all(f,ctrl); remove_all(f,wl)
                    insert(f,ctrl,pred+1); insert(f,wl,pred+2)
                }
                exit
            }
            p="PREROUTING"; g="HNC_PREROUTE_GUARD"
            remove_all(p,"HNC_RESTORE")
            if (seen[p,g]!=1 || at[p,g]!=1) { remove_all(p,g); insert(p,g,1) }

            n=split("HNC_RESTORE HNC_MARK HNC_STATS HNC_TCPMSS",names," ")
            need=mss ? 4 : 3
            for (i=1;i<=n;i++) {
                c=names[i]
                if (i<=need && (seen[f,c]!=1 || at[f,c]!=i)) rebuild=1
                if (i>need && seen[f,c]>0) rebuild=1
            }
            if (rebuild) {
                for (i=1;i<=n;i++) remove_all(f,names[i])
                for (i=1;i<=need;i++) insert(f,names[i],i)
            }
            p="POSTROUTING"; save="HNC_SAVE"; eg="HNC_EGRESS_FIX"
            if (seen[p,save]!=1 || at[p,save]!=app+1 || seen[p,eg]!=1 || at[p,eg]!=idx[p]) {
                remove_all(p,save); remove_all(p,eg)
                insert(p,save,app+1); print "append",p,eg
            }
        }' "$3"
}

_hncip_links() {
    local cmd=$1 table=$2 file=$3 op parent chain pos
    _hncip_link_plan "$table" "$_HC_MSS" "$file" > "$file.links" || return 1
    while read -r op parent chain pos; do
        case "$op" in
            del) set -- -D "$parent" -j "$chain" ;;
            insert) set -- -I "$parent" "$pos" -j "$chain" ;;
            append) set -- -A "$parent" -j "$chain" ;;
            *) return 1 ;;
        esac
        _hncip_run "$cmd" "$table" "$@" || return 1
    done < "$file.links"
}

_hncip_verify() {
    local cmd=$1 table=$2 file=$3 chain names plan
    _hncip_read "$cmd" "$table" "$file.after" || return 1
    plan=$(_hncip_link_plan "$table" "$_HC_MSS" "$file.after") || return 1
    [ -z "$plan" ] || { log "$cmd $table links not verified"; return 1; }
    if [ "$table" = mangle ]; then
        names="HNC_PREROUTE_GUARD HNC_RESTORE HNC_SAVE HNC_EGRESS_FIX"
        [ "$_HC_MSS" != 1 ] || names="$names HNC_TCPMSS"
        for chain in $names; do
            _hncip_static_ready "$file.after" "$chain" || return 1
        done
        names="$names HNC_MARK HNC_STATS"
    else
        names="HNC_CTRL HNC_WHITELIST"
    fi
    for chain in $names; do
        grep -qx -- "-N $chain" "$file.after" || return 1
    done
}

# 快照与 tc_restore_plan 的大小、时间边界保持一致。拒绝链接、管道和拷贝中已被替换的文件。
_hncip_snapshot() {
    local src=$1 dst=$2 cap=$3 key size
    [ -f "$src" ] && [ ! -L "$src" ] || return 1
    key=$(stat -c '%d:%i:%s:%Y' "$src") || return 1
    size=${key%:*}; size=${size##*:}
    [ "$size" -ge 0 ] && [ "$size" -le "$cap" ] || return 1
    head -c "$((cap+1))" "$src" > "$dst" || return 1
    if [ "${4:-}" = keep_time ]; then touch -r "$src" "$dst" || return 1; fi
    [ -f "$src" ] && [ ! -L "$src" ] &&
        [ "$key" = "$(stat -c '%d:%i:%s:%Y' "$src")" ] && [ "$size" = "$(stat -c %s "$dst")" ]
}

_hncip_policy_files() {
    local state="$HNC_DIR/data"
    [ -s "$HNC_DIR/bin/tc_restore_plan.sh" ] && [ -s "$HNC_DIR/bin/json_guard.sh" ] ||
        { log "firewall policy parser unavailable"; return 1; }
    _hncip_snapshot "$state/rules.json" "$_HC_TMP/rules.json" 4194304 || return 1
    if [ -e "$state/app_limits.flat" ] || [ -L "$state/app_limits.flat" ]; then
        _hncip_snapshot "$state/app_limits.flat" "$_HC_TMP/app_limits.flat" 1048576 || return 1
    fi
    return 0
}

# 设备表归属由 TC 共用解析器判定。原样保留文件时间，不能将旧表复制成刚更新的数据。
_hncip_clients() {
    local file rc=0
    _HC_IFACE="${HNC_IPT_IFACE:-}"
    [ -n "$_HC_IFACE" ] || _HC_IFACE=$(sed -n 's/^ACTIVE://p' "$HNC_DIR/run/hnc_state" 2>/dev/null | head -n1)
    case "$_HC_IFACE" in -*|*[!a-zA-Z0-9_.:-]*) return 1 ;; esac
    _HC_SOURCE=""
    : > "$_HC_TMP/live" || return 1
    for file in "$HNC_DIR/data/devices.json" "$HNC_DIR/run/devices.flat"; do
        if [ -e "$file" ] || [ -L "$file" ]; then
            [ -f "$file" ] && [ ! -L "$file" ] || return 1
            _HC_SOURCE=$file
            break
        fi
    done
    [ -n "$_HC_SOURCE" ] || return 0
    [ -f "$_HC_TMP/rules.json" ] || _hncip_policy_files || return 1
    _hncip_snapshot "$_HC_SOURCE" "$_HC_TMP/${_HC_SOURCE##*/}" 4194304 keep_time || return 1
    # 没有接口证据时只允许旧版无接口字段的记录，不把其他接口视为当前热点。
    sh "$HNC_DIR/bin/tc_restore_plan.sh" "${_HC_IFACE:--}" --clients "$_HC_TMP" > "$_HC_TMP/clients" || rc=$?
    if [ "$rc" = 3 ]; then
        log "client evidence expired, address rules unavailable"
        return 0
    fi
    [ "$rc" = 0 ] || { log "invalid client evidence"; return 1; }
    awk '
        $1!="client" || NF<4 || $4!~/^[01]$/ {exit 1}
        $4=="1" && $3!="-" {print tolower($2), $3}
    ' "$_HC_TMP/clients" > "$_HC_TMP/live"
}

_hncip_same_clients() {
    local file
    for file in "$HNC_DIR/data/devices.json" "$HNC_DIR/run/devices.flat"; do
        if [ -e "$file" ] || [ -L "$file" ]; then
            [ -f "$file" ] && [ ! -L "$file" ] && [ "$file" = "$_HC_SOURCE" ] &&
                cmp -s "$_HC_TMP/${file##*/}" "$file"
            return $?
        fi
    done
    [ -z "$_HC_SOURCE" ]
}

_hncip_neighbors6() {
    local iface=$1
    case "$iface" in ''|-*|*[!a-zA-Z0-9_.:-]*) return 1 ;; esac
    if ! "${IP_BIN:-ip}" -6 neigh show dev "$iface" > "$_HC_TMP/v6.neigh" 2>/dev/null; then
        "${IP_BIN:-ip}" neigh show dev "$iface" > "$_HC_TMP/v6.neigh" 2>/dev/null || return 1
    fi
    awk -v dev="$iface" '
        $1~/^[0-9a-fA-F:]+$/ && $1~/:/ && $NF !~ /^(FAILED|INCOMPLETE)$/ {
            ip=tolower($1)
            if (ip~/^(fe[89ab][0-9a-f]:|ff|::$|::1$)/) next
            mac=""; iface=""
            for (i=2;i<NF;i++) {
                if ($i=="lladdr") mac=tolower($(i+1))
                if ($i=="dev") iface=$(i+1)
            }
            if ((iface=="" || iface==dev) && length(mac)==17 && mac~/^[0-9a-f:]+$/) print mac,ip
        }' "$_HC_TMP/v6.neigh" > "$_HC_TMP/live6"
}

# 仅在恢复已有动态策略时加载权威配置。文件缺失或不合法时拒绝按空配置清表。
_hncip_load_policy() {
    local parser="$HNC_DIR/bin/tc_restore_plan.sh" rc=0
    grep -qE '^-A (HNC_MARK|HNC_CTRL) ' "$_HC_TMP"/v[46].mangle "$_HC_TMP"/v[46].filter 2>/dev/null || rc=$?
    [ "$rc" != 1 ] || return 0
    [ "$rc" = 0 ] && _hncip_policy_files && _hncip_clients || return 1
    # 只读解析，不重入 tc_manager 的动作锁。必须完整成功后才能消费输出。
    sh "$parser" "${_HC_IFACE:--}" --firewall "$_HC_TMP" > "$_HC_TMP/policies" ||
        { log "invalid firewall policy snapshot"; return 1; }
    : > "$_HC_TMP/live6" || return 1
    if [ -n "$_HC_IFACE" ] && { grep -qE '^-A HNC_MARK -d [0-9a-fA-F:]+:' "$_HC_TMP/v6.mangle" 2>/dev/null ||
            grep -qE '^-A HNC_CTRL -d [0-9a-fA-F:]+:' "$_HC_TMP/v6.filter" 2>/dev/null; }; then
        _hncip_neighbors6 "$_HC_IFACE" || return 1
    fi
    return 0
}

# 从 -S 中只取 HNC 固定形状的选择器。保留仍属当前设备的 MAC 规则与计数器。
# 没有当前代际的在线绑定，或者一个地址有多个归属时，不能保留单独的地址键。
_hncip_dynamic_plan() {
    local selectors=${2:-0}
    if [ "$selectors" = 1 ]; then set -- "$1"
    else set -- "$_HC_TMP/policies" "$_HC_TMP/live" "$_HC_TMP/live6" "$1"; fi
    awk -v selectors="$selectors" -v root="$_HC_TMP" -v iface="$_HC_IFACE" "$_IPT_IP6_CANON_AWK"'
        function mac_ok(m, a,i) {
            if (split(m,a,":")!=6) return 0
            for (i=1;i<=6;i++) if (length(a[i])!=2 || a[i]!~/^[0-9a-f]+$/) return 0
            return 1
        }
        function ip_ok(ip, a,i) {
            if (split(ip,a,"[.]")!=4) return 0
            for (i=1;i<=4;i++) if (a[i]!~/^[0-9]+$/ || a[i]+0>255) return 0
            return 1
        }
        FILENAME==root"/policies" {
            m=tolower($2)
            if (!mac_ok(m)) exit 1
            if ($1=="blacklist" && NF==2) { denied[m]=1; next }
            if ($1!="mark" || NF!=3 || $3!~/^[1-9][0-9]?$/) exit 1
            slot=sprintf("0x%x0000",128+$3)
            if ((m in mark) || (slot in bymark)) exit 1
            mark[m]=slot
            bymark[slot]=m
            next
        }
        FILENAME==root"/live" || FILENAME==root"/live6" {
            if (!NF || $1~/^#/) next
            m=tolower($1)
            if (!mac_ok(m) || (FILENAME==root"/live" && !ip_ok($2)) || NF>3) exit 1
            if (!iface || (NF==3 && $3!=iface)) next
            key=canon_ip6($2)
            if ((key in holder) && holder[key]!=m) conflict[key]=1
            holder[key]=m
            next
        }
        $1=="-A" && ($2=="HNC_MARK" || $2=="HNC_CTRL") {
            mac="";ip="";side="";slot="";target="";kind=""
            for (i=3;i<NF;i++) {
                if ($i=="--mac-source") mac=tolower($(i+1))
                if ($i=="-s" || $i=="-d") {side=$i;ip=tolower($(i+1));sub(/\/(32|128)$/,"",ip)}
                if ($i=="--set-xmark") {
                    split(tolower($(i+1)),bits,"/")
                    sub(/^0x0+/,"0x",bits[1]);sub(/^0x0+/,"0x",bits[2])
                    if (bits[2]=="0xff0000") slot=bits[1]
                }
                if ($i=="-j") target=$(i+1)
            }
            if (mac!="" && !mac_ok(mac)) next
            if (ip!="" && !ip_ok(ip) && !(ip~/^[0-9a-f:]+$/ && ip~/:/)) next
            key=canon_ip6(ip)
            owner=((key in conflict) || !(key in holder))?"":holder[key]
            if ($2=="HNC_MARK" && target=="MARK" && slot~/^0x[89abcdef][0-9a-f]0000$/) {
                if (mac!="" && !side) {kind="mark_mac";keep=(mark[mac]==slot)}
                if (mac!="" && side=="-s") {kind="mark_src";keep=(mark[mac]==slot && mac==owner)}
                if (mac=="" && side=="-d") {
                    kind="mark_dst"
                    keep=(owner!="" && bymark[slot]==owner)
                    # 临时 IPv6 地址轮换由 v6_sync 的同代快照维护宽限。可证实换主时仍立即删除。
                    if (ip~/:/ && !(key in holder) && bymark[slot]!="") keep=1
                }
            } else if ($2=="HNC_CTRL" && (target=="DROP" || target=="REJECT")) {
                # -S 会前移协议，给 --dport 补 -m udp，并在主机地址后补掩码。
                # 只认完整模板，不能将其他端口、条件或网段认成整机封禁。
                line=tolower($0)
                mexpr="-m mac --mac-source " mac
                prefix="-a hnc_ctrl "
                if (mac!="" && !side) {
                    if (line==prefix mexpr " -j drop") kind="drop_mac"
                    sub("^" prefix mexpr " -p ",prefix "-p ",line)
                    if (line==prefix "-p tcp -j drop" || line==prefix "-p tcp " mexpr " -j drop") kind="drop_tcp"
                    if (line==prefix "-p tcp -j reject --reject-with tcp-reset" ||
                        line==prefix "-p tcp " mexpr " -j reject --reject-with tcp-reset") kind="reject_tcp"
                    if (line==prefix "-p udp --dport 443 -j drop" || line==prefix "-p udp -m udp --dport 443 -j drop" ||
                        line==prefix "-p udp " mexpr " --dport 443 -j drop" ||
                        line==prefix "-p udp " mexpr " -m udp --dport 443 -j drop") kind="drop_quic"
                    keep=(mac in denied)
                } else if (ip!="" && target=="DROP") {
                    if (ip~/:/) sub(/\/128 /," ",line); else sub(/\/32 /," ",line)
                    if (side=="-s" && mac!="" && line==prefix "-s " ip " " mexpr " -j drop") {
                        kind="drop_pair";keep=(mac in denied && owner==mac)
                    }
                    if (line==prefix "-s " ip " -j drop") {kind="drop_src";keep=0}
                    if (line==prefix "-d " ip " -j drop") {kind="drop_dst";keep=(owner in denied)}
                }
            }
            if (kind!="" && (selectors || !keep || seen[$0]++)) print kind,(mac?mac:"-"),(ip?ip:"-"),(slot?slot:"-")
        }' "$@"
}

_hncip_delete() {
    local cmd=$1 table=$2 kind=$3 mac=$4 ip=$5 slot=$6
    if [ "$slot" != "-" ]; then slot=$(printf '0x%08x' "$slot") || return 1; fi
    case "$kind" in
        mark_mac) set -- HNC_MARK -m mac --mac-source "$mac" -m mark --mark "0x0/$DEV_MARK_MASK" -j MARK --set-xmark "$slot/$DEV_MARK_MASK" ;;
        mark_src) set -- HNC_MARK -s "$ip" -m mac --mac-source "$mac" -j MARK --set-xmark "$slot/$DEV_MARK_MASK" ;;
        mark_dst) set -- HNC_MARK -d "$ip" -j MARK --set-xmark "$slot/$DEV_MARK_MASK" ;;
        drop_mac) set -- HNC_CTRL -m mac --mac-source "$mac" -j DROP ;;
        drop_pair) set -- HNC_CTRL -s "$ip" -m mac --mac-source "$mac" -j DROP ;;
        drop_src) set -- HNC_CTRL -s "$ip" -j DROP ;;
        drop_dst) set -- HNC_CTRL -d "$ip" -j DROP ;;
        drop_quic) set -- HNC_CTRL -m mac --mac-source "$mac" -p udp --dport 443 -j DROP ;;
        drop_tcp) set -- HNC_CTRL -m mac --mac-source "$mac" -p tcp -j DROP ;;
        reject_tcp) set -- HNC_CTRL -m mac --mac-source "$mac" -p tcp -j REJECT --reject-with tcp-reset ;;
        *) return 1 ;;
    esac
    _hncip_run "$cmd" "$table" -D "$@"
}

_hncip_prune() {
    local cmd=$1 table=$2 file=$3 kind mac ip slot pending
    [ -f "$_HC_TMP/policies" ] || return 0
    _hncip_dynamic_plan "$file.after" > "$file.prune" || return 1
    [ -s "$file.prune" ] || return 0
    cmp -s "$_HC_TMP/rules.json" "$HNC_DIR/data/rules.json" || return 1
    if [ -e "$_HC_TMP/app_limits.flat" ] || [ -e "$HNC_DIR/data/app_limits.flat" ]; then
        cmp -s "$_HC_TMP/app_limits.flat" "$HNC_DIR/data/app_limits.flat" || return 1
    fi
    _hncip_same_clients || return 1
    while read -r kind mac ip slot; do
        _hncip_delete "$cmd" "$table" "$kind" "$mac" "$ip" "$slot" || return 1
    done < "$file.prune"
    _hncip_read "$cmd" "$table" "$file.final" || return 1
    pending=$(_hncip_dynamic_plan "$file.final") || return 1
    [ -z "$pending" ]
}

_hncip_init() {
    local cmd table file
    : > "$_HC_TMP/created" || return 1
    _hncip_load_policy || return 1
    # 在挂入口之前验证必要扩展、所有可用表和每个固定规则，防止半成品暴露到转发路径。
    for _HC_STACK in v4 v6; do
        cmd=$IPT; [ "$_HC_STACK" = v4 ] || cmd=$IP6T
        file="$_HC_TMP/$_HC_STACK.mangle"
        if [ -e "$file" ]; then
            _hncip_prepare_mangle "$cmd" "$file" || return 1
            echo "$_HC_MSS" > "$file.mss" || return 1
        fi
        file="$_HC_TMP/$_HC_STACK.filter"
        if [ -e "$file" ]; then
            _hncip_chain "$cmd" filter "$file" HNC_CTRL && _hncip_chain "$cmd" filter "$file" HNC_WHITELIST || return 1
        fi
    done
    for _HC_STACK in v4 v6; do
        cmd=$IPT; [ "$_HC_STACK" = v4 ] || cmd=$IP6T
        for table in mangle filter; do
            file="$_HC_TMP/$_HC_STACK.$table"
            [ -e "$file" ] || continue
            if [ "$table" = mangle ]; then read -r _HC_MSS < "$file.mss" || return 1; fi
            _hncip_links "$cmd" "$table" "$file" && _hncip_verify "$cmd" "$table" "$file" || return 1
        done
    done
    for _HC_STACK in v4 v6; do
        cmd=$IPT; [ "$_HC_STACK" = v4 ] || cmd=$IP6T
        for table in mangle filter; do
            file="$_HC_TMP/$_HC_STACK.$table"
            [ ! -e "$file" ] || _hncip_prune "$cmd" "$table" "$file" || return 1
        done
    done
    if grep -q '^v6 mangle HNC_STATS$' "$_HC_TMP/created" 2>/dev/null; then
        rm -f "$HNC_DIR/run/stats_v6_map" "$HNC_DIR/run/stats_v6_retired" || return 1
    fi
    return 0
}

_hncip_cleanup() {
    local cmd table file rc=0
    for _HC_STACK in v4 v6; do
        cmd=$IPT; [ "$_HC_STACK" = v4 ] || cmd=$IP6T
        for table in mangle filter; do
            file="$_HC_TMP/$_HC_STACK.$table"
            [ ! -e "$file" ] || _hncip_cleanup_table "$cmd" "$table" "$file" || rc=1
        done
    done
    [ "$rc" = 0 ] || return 1
    rm -f "$HNC_DIR/run/stats_v6_map" "$HNC_DIR/run/stats_v6_retired"
}

_hncip_release() {
    [ -z "$_HC_TMP" ] || rm -rf "$_HC_TMP"
    stats_unlock
    gate_unlock
}

hnc_ipt_lifecycle() {
    local action=$1 rc=0 v4 v6 mangle6 filter6
    _ipt_resolve
    gate_lock || return 11
    stats_lock || { gate_unlock; return 11; }
    _HC_TMP=""
    trap '_hncip_release' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    umask 077
    _HC_TMP=$(mktemp -d "$HNC_DIR/run/.iptables.XXXXXX") || return 1
    _hncip_probe || { log "$action: cannot verify current tables"; return 1; }
    if [ "$action" = init ]; then
        # Android 拥有系统转发开关。记录依赖状态，不代替系统打开 IPv4 或 IPv6 转发。
        v4=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
        v6=$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)
        log "system forwarding v4=${v4:-unknown} v6=${v6:-unknown}"
        if ! _hncip_init; then
            _hncip_rollback
            rc=1
        fi
    else
        _hncip_cleanup || rc=1
    fi
    if [ "$rc" = 0 ]; then
        mangle6=verified; filter6=verified
        [ -f "$_HC_TMP/v6.mangle" ] || mangle6=unsupported
        [ -f "$_HC_TMP/v6.filter" ] || filter6=unsupported
        log "$action verified v4=mangle,filter ipv6_mangle=$mangle6 ipv6_filter=$filter6"
    else
        log "$action failed or incomplete, retry required"
    fi
    return "$rc"
}

# 新增必须有完整且唯一的直连入口；解封允许已消失的链。条件入口、其他链引用
# 或前置全放行均不能作为 HNC 的挂接证明，尤其不能在外部引用下修改 HNC_CTRL。
_hncip_block_chain() {
    awk -v adding="$2" '
        $1=="-N" && $2=="HNC_CTRL" {decl++}
        $1=="-A" {
            if ($2=="HNC_CTRL") {
                body=1
                if (adding && $0~/ -j (ACCEPT|RETURN)( |$)/) bad=1
            }
            if (adding && !link && $0~/^-A FORWARD -j (ACCEPT|RETURN)$/) bad=1
            for (i=3;i<NF;i++) if (($i=="-j" || $i=="-g") && $(i+1)=="HNC_CTRL") {
                if ($0=="-A FORWARD -j HNC_CTRL") link++
                else bad=1
            }
        }
        END {exit (bad || link>1 || decl>1 || ((link || body) && !decl) || (adding && !link))}
    ' "$1" || { log "unsafe or missing HNC_CTRL hook"; return 1; }
}

# gate 序列化跨 MAC 的归属变更，避免快照到删除之间被另一个 HNC 设备操作抢先复用。
_hncip_device_plan() {
    local table=$1 mac=$2 slot=$3 retain=$4 stack cmd file rc v6=0 policies=/dev/null
    : > "$_HC_TMP/items" || return 1
    for stack in v4 v6; do
        cmd=$IPT; [ "$stack" = v4 ] || cmd=$IP6T
        file="$_HC_TMP/$stack.$table"
        if ! command -v "${cmd%% *}" >/dev/null 2>&1; then
            if [ "$stack" = v6 ] && [ ! -d /proc/sys/net/ipv6 ]; then continue; fi
            return 1
        fi
        rc=0
        _hncip_read "$cmd" "$table" "$file" || rc=$?
        if [ "$rc" = 3 ] && [ "$stack" = v6 ]; then continue; fi
        [ "$rc" = 0 ] || return 1
        if [ "$table" = filter ]; then
            _hncip_block_chain "$file" "$retain" || return 1
            [ "$stack" != v6 ] || v6=1
        fi
        _hncip_dynamic_plan "$file" 1 > "$file.selectors" || return 1
        awk -v s="$stack" '{print s,$0}' "$file.selectors" >> "$_HC_TMP/items" || return 1
    done
    if [ "$table" = filter ]; then
        [ -z "$_HC_BLOCK_V6" ] || [ "$_HC_BLOCK_V6" = "$v6" ] || return 1
        _HC_BLOCK_V6=$v6
        if [ -z "$retain" ] && [ -n "$_HC_IFACE" ] && grep -q '^v6 drop_dst ' "$_HC_TMP/items"; then
            _hncip_neighbors6 "$_HC_IFACE" || return 1
        fi
    fi
    # 看门狗可直接重放 TC，未必先执行防火墙 init。仅发现本机旧配对时核对换主。
    # 先读取整份黑名单，不能因新持有者的 MAC 规则还没重放就撤掉它的下行封禁。
    if [ "$_HC_BLOCK_REPLAY" = 1 ] && grep -q "^v4 drop_pair $mac " "$_HC_TMP/items"; then
        if [ ! -f "$_HC_TMP/policies" ]; then
            _hncip_clients || return 1
            if [ -n "$_HC_IFACE" ] && [ -s "$_HC_TMP/live" ]; then
                sh "$HNC_DIR/bin/tc_restore_plan.sh" "$_HC_IFACE" --firewall "$_HC_TMP" > "$_HC_TMP/policies" || return 1
            fi
        fi
        if [ -f "$_HC_TMP/policies" ]; then
            _hncip_same_clients && cmp -s "$_HC_TMP/rules.json" "$HNC_DIR/data/rules.json" || return 1
            policies="$_HC_TMP/policies"
        fi
    fi
    awk -v table="$table" -v mac="$mac" -v slot="$slot" -v retain="$retain" -v replay="$_HC_BLOCK_REPLAY" -v root="$_HC_TMP" "$_IPT_IP6_CANON_AWK"'
        FILENAME==root"/policies" {if ($1=="blacklist") denied[$2]=1; next}
        FILENAME==root"/live" || FILENAME==root"/live6" {
            key=canon_ip6($2)
            if ((key in live) && live[key]!=$1) conflict[key]=1
            live[key]=$1
            next
        }
        table=="mangle" && $2~/^mark_/ {
            if ($3==mac && $5!=slot) newer=1
            if ($5!=slot) next
            if ($3==mac) print
            else if ($3!="-") reused=1
            else dst[++count]=$0
        }
        table=="filter" && $2~/^(drop_|reject_)/ {
            key=canon_ip6($4)
            if ($3==mac) {
                if ($2=="drop_mac") own[$1]=1
                if (replay && ($1!="v4" || !(mac in denied) || live[key]=="" || conflict[key])) next
                if (retain!="" && ($2!="drop_pair" || $4==retain || (retain=="-" && live[key]==mac))) next
                if (replay) { stale[++n]=$0; old[n]=key; next }
                print
                if ($2=="drop_pair") remove[key]=1
            } else if ($3!="-") {
                if ($2=="drop_mac") blocked[$3]=1
                if ($2=="drop_pair") {other[key]=1; if ($3==live[key]) paired[key]=1}
            } else if ($2=="drop_src" || $2=="drop_dst") {
                dst[++count]=$0; addr[count]=key; stack[count]=$1
            }
        }
        END {
            if (table=="mangle" && (reused || newer)) print "retain" > (root"/reused")
            # 接手者仍被封禁且没有自己的配对时保留旧证据，避免再次换主后只剩孤立的目的地址。
            for (i=1;i<=n;i++) {
                key=old[i]
                if (!paired[key] && (blocked[live[key]] || (live[key] in denied))) continue
                print stale[i]; remove[key]=1
            }
            for (i=1;i<=count;i++) {
                if (table=="mangle") { if (!reused) print dst[i]; continue }
                key=addr[i]
                # 单独地址只由已验证的源 MAC+地址配对，或同栈全量封禁及实时唯一归属证明。
                # blocked_ip / 缓存 IP 和操作参数均不是证明，不据此删除其他设备的规则。
                if (other[key] || blocked[live[key]] || conflict[key]) continue
                if (remove[key] || (retain=="" && own[stack[i]] && live[key]==mac)) print dst[i]
            }
        }' "$policies" "$_HC_TMP/live" "$_HC_TMP/live6" "$_HC_TMP/items"
}

# 仅识别完整设备位掩码的目的地址/源 MAC 配对。使用当前归属核实换绑，拒绝按 mark 前缀猜测。
_hncip_stale_addresses() {
    local cmd=$1 mac=$2 mark=$3 family=$4 ip=$5 slot file="$_HC_TMP/current" neighbors=/dev/null
    slot=$(printf '0x%x' "$mark") || return 1
    _hncip_run "$cmd" mangle -S HNC_MARK > "$file" || return 1
    _hncip_dynamic_plan "$file" 1 > "$file.selectors" || return 1
    [ "$family" != v6 ] || neighbors="$_HC_TMP/live6"
    awk -v slot="$slot" -v mac="$mac" -v ip="$ip" -v family="$family" \
        -v live="$neighbors" -v verified="$_HC_SOURCE" "$_IPT_IP6_CANON_AWK"'
        FILENAME==live {
            addr=canon_ip6($2)
            if ((addr in holder) && holder[addr]!=$1) conflict[addr]=1
            holder[addr]=$1
            next
        }
        family=="v4" && $1=="mark_src" && $2==mac && $4==slot && $3!=ip {print}
        $1=="mark_dst" {
            if (family=="v4") {
                if ($4==slot && $3!=ip) print
                else if (verified!="" && $3==ip && $4!=slot) print
                next
            }
            addr=canon_ip6($3)
            if (!(addr in holder)) next
            if ($4==slot && (conflict[addr] || holder[addr]!=mac)) print
            else if ($4!=slot && !conflict[addr] && holder[addr]==mac) print
        }' "$neighbors" "$file.selectors"
}

_hncip_gc_addresses() {
    local cmd=$1 plan="$_HC_TMP/stale" kind owner addr slot pending
    _hncip_stale_addresses "$@" > "$plan" || return 1
    [ -s "$plan" ] || return 0
    while read -r kind owner addr slot; do
        _hncip_delete "$cmd" mangle "$kind" "$owner" "$addr" "$slot" 2>/dev/null ||
            log "stale $kind remove failed, verifying"
    done < "$plan"
    pending=$(_hncip_stale_addresses "$@") || return 1
    [ -z "$pending" ] || { log "stale device addresses remain"; return 1; }
}

# 旧设备的 MAC-only 重放没有地址证据。新设备已占用该槽时，不能回收它的下行规则。
_hncip_slot_available() {
    local mac=$1 slot cmd file="$_HC_TMP/slot"
    slot=$(printf '0x%x' "$2") || return 1
    for cmd in "$IPT" "$IP6T"; do
        if [ "$cmd" = "$IP6T" ] && [ "$IPV6_OK" != 1 ]; then continue; fi
        _hncip_run "$cmd" mangle -S HNC_MARK > "$file" || return 1
        _hncip_dynamic_plan "$file" 1 > "$file.selectors" || return 1
        awk -v mac="$mac" -v slot="$slot" '
            $1~/^mark_/ && $2!="-" && $2!=mac && $4==slot {exit 1}
        ' "$file.selectors" || { log "mark slot $slot is already owned"; return 1; }
    done
}

_hncip_device_release() {
    [ -z "$_HC_TMP" ] || rm -rf "$_HC_TMP"
    if [ -n "$_HC_HELD_MAC" ]; then mac_unlock "$_HC_HELD_MAC"; else gate_unlock; fi
}

_hncip_apply_device_plan() {
    local file=$1 table=$2 stack kind owner addr mark cmd
    while read -r stack kind owner addr mark; do
        cmd=$IPT; [ "$stack" = v4 ] || cmd=$IP6T
        _hncip_delete "$cmd" "$table" "$kind" "$owner" "$addr" "$mark" 2>/dev/null ||
            log "$table $kind failed or already removed, verifying"
    done < "$file"
}

# -C 成功只表明命令接受了查询。独立检查 -S 的完整规则，不能把 TCP/UDP
# 子集、错误地址或某一族的规则当作双栈已生效。
_hncip_block_verified() {
    awk -v mac="$1" -v ip="$2" -v v6="$_HC_BLOCK_V6" '
        $3==mac && $2=="drop_mac" {blocked[$1]=1}
        $3==mac && ($2=="drop_tcp" || $2=="reject_tcp") {tcp[$1]=1}
        $1=="v4" && $2=="drop_pair" && $3==mac && $4==ip {pair=1}
        $1=="v4" && $2=="drop_dst" && $4==ip {dst=1}
        END {exit !(blocked["v4"] && tcp["v4"] && (!v6 || (blocked["v6"] && tcp["v6"])) &&
            (ip=="-" || (pair && dst)))}
    ' "$_HC_TMP/items"
}

hnc_ipt_device_update() {
    local action=$1 ip=$2 mac extra=$4 table slot=- plan mark pending retain="" verb
    mac=$(_mac_sanitize "$3") || return 1
    case "$action" in
        mark) table=mangle ;;
        unmark)
            table=mangle
            mark=$(hnc_dev_mark_hex "$extra") || return 1
            slot=$(printf '0x%x' "$mark") || return 1 ;;
        blacklist_add) table=filter; retain=${ip:--}; verb=bl_add ;;
        blacklist_remove|bl_del) table=filter; verb=bl_del ;;
        *) return 1 ;;
    esac
    _ipt_resolve
    _HC_HELD_MAC=""
    if [ "$action" = mark ] && [ "$ip" != "-" ]; then
        mac_lock "$mac" || return 11
        _HC_HELD_MAC=$mac
    else
        gate_lock || return 11
    fi
    _HC_TMP=""
    trap '_hncip_device_release' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    umask 077
    _HC_TMP=$(mktemp -d "$HNC_DIR/run/.iptables.XXXXXX") || return 1
    # 空参数重放 MAC，只有已证实换主的旧 IPv4 配对才参与回收。
    # 交互式 MAC-only 更新用显式 "-"，会按当期客户端表清过期配对。
    _HC_BLOCK_REPLAY=0
    : > "$_HC_TMP/live6" || return 1
    case "$action:$ip" in
        blacklist_add:) _HC_BLOCK_REPLAY=1; : > "$_HC_TMP/live" || return 1 ;;
        unmark:*|mark:-) : > "$_HC_TMP/live" || return 1 ;;
        *) _hncip_clients || return 1 ;;
    esac
    if [ "$action" = mark ]; then
        mark_device "$ip" "$mac" "$extra"
        return $?
    fi
    log "$action $ip ($mac) slot=$slot"
    plan="$_HC_TMP/remove"
    _HC_BLOCK_V6=""
    _hncip_device_plan "$table" "$mac" "$slot" "$retain" > "$plan" || return 1
    if [ "$action" = blacklist_add ] && ! _hncip_block_verified "$mac" "$retain"; then
        _IPV6_FILTER_PROBED=1
        IPV6_FILTER_OK=$_HC_BLOCK_V6
        blacklist_add "$retain" "$mac" || return 1
        _hncip_device_plan "$table" "$mac" "$slot" "$retain" > "$plan" || return 1
        _hncip_block_verified "$mac" "$retain" || return 1
    fi
    # v6_sync 在删除标记之前仍需从 HNC_MARK 反查 TC 所属槽位。复用后只移除旧 MAC 项。
    if [ "$action" = unmark ] && [ ! -e "$_HC_TMP/reused" ] &&
        { [ -f "$HNC_DIR/run/v6/$mac" ] || grep -q '^v6 mark_' "$plan"; }; then
        sh "$HNC_DIR/bin/v6_sync.sh" clear "$mac" || return $?
        # v6_sync 已核验并回收其拥有的目标地址，不再重复操作已消失的条目。
        _hncip_device_plan "$table" "$mac" "$slot" "$retain" > "$plan" || return 1
    fi
    # 先删除无 MAC 的地址，再复核。失败时保留源地址与 MAC 的对应关系，下一轮仍能重试。
    if [ "$table" = filter ] && [ -s "$plan" ]; then
        awk '$2=="drop_dst" || $2=="drop_src"' "$plan" > "$plan.address" || return 1
        if [ -s "$plan.address" ]; then
            _HC_BLOCK_TOUCHED=1
            _hncip_apply_device_plan "$plan.address" "$table"
            _hncip_device_plan "$table" "$mac" "$slot" "$retain" > "$plan" || return 1
            if grep -qE ' (drop_dst|drop_src) ' "$plan"; then
                log "$action incomplete: address still attached"
                return 1
            fi
            _HC_BLOCK_UPDATED=1
        fi
    fi
    if [ -s "$plan" ]; then
        [ "$table" != filter ] || _HC_BLOCK_TOUCHED=1
        _hncip_apply_device_plan "$plan" "$table"
        pending=$(_hncip_device_plan "$table" "$mac" "$slot" "$retain") || return 1
        [ -z "$pending" ] || { log "$action incomplete for $mac"; return 1; }
    fi
    if [ "$table" = filter ]; then
        if [ "$verb" = bl_add ]; then
            _ipt_binding_ok "$retain" "$mac" && _hncip_block_verified "$mac" "$retain" || return 1
        fi
        printf 'BLOCKLIST=applied action=%s v6=%s\n' "$verb" "$_HC_BLOCK_V6"
    fi
}
