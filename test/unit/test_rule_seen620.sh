#!/system/bin/sh
# 临时目录内核验离线规则清理的时间依据，每组均独立建表。
seen_mac="02:00:00:00:00:17"
read_seen() (
    export HNC_DIR="$HNC_TEST_DIR"
    . "$HNC_REPO_ROOT/bin/hnc_clock.sh"
    . "$HNC_REPO_ROOT/bin/hnc_rule_seen.sh"
    hnc_rule_seen "$@"
)
seen_check() {
    local fixture="$2" p="$HNC_TEST_DIR/data/rule_seen.v1" actual rc=0
    test_start "最近在线：$1"
    case "$fixture" in
        missing) ;;
        link) ln -s "$HNC_TEST_DIR/not-found" "$p" || { test_fail "未创建链接"; return; } ;;
        pending) : > "$HNC_TEST_DIR/run/rule_seen.pending" ;;
        fifo) mkfifo "$p" || { test_fail "未创建管道"; return; } ;;
        *) printf '%b' "$fixture" > "$p" || { test_fail "未写入临时文件"; return; } ;;
    esac
    actual=$(read_seen "$seen_mac" 1800000000 "$3") || rc=$?
    if [ "$4" = reject ]; then
        [ "$rc" != 0 ] && [ -z "$actual" ] && test_pass || test_fail "意外放行，结果 $actual"
    elif [ "$rc" = 0 ] && [ "$actual" = "$4" ]; then
        test_pass
    else
        test_fail "应为 $4，实际 $actual，返回 $rc"
    fi
}
one="v1\t1791000000\t1799999900\t1\n$seen_mac\t"
seen_check "未有收据时兼容原始时间" missing 1790000000 1790000000
seen_check "长期使用后刚离线，保护到最近观测加写入间隔" "${one}1799980000\n" 1790000000 1799983600
seen_check "配置变更更晚，按配置时间" "${one}1799980000\n" 1799999999 1799999999
seen_check "保护时间不能超过当前时间" "${one}1799999899\n" 1790000000 1800000000
seen_check "最近一次持久化尚未确认" pending 1790000000 reject
seen_check "其它设备不续期，新启用保护起点生效" "v1\t1791000000\t1799999900\t1\n02:00:00:00:00:18\t1799999899\n" 1790000000 1791000000
seen_check "截断文件" "v1\t1791000000\t1799999900\t1\n" 1790000000 reject
seen_check "重复设备" "v1\t1791000000\t1799999900\t2\n$seen_mac\t1799980000\n$seen_mac\t1799999000\n" 1790000000 reject
seen_check "未来提交" "v1\t1791000000\t1800000001\t0\n" 1790000000 reject
seen_check "不可用秒数不会在 mksh 回绕" "${one}9999999999\n" 1790000000 reject
seen_check "半写入缺少换行" "${one}1799990000" 1790000000 reject
seen_check "悬空软链" link 1790000000 reject
if command -v mkfifo >/dev/null 2>&1; then seen_check "管道读取立即拒绝" fifo 1790000000 reject; fi

test_start "最近在线：一次批量筛选与单项合并同口径，后半段损坏不得输出半张表"
seen_table() (
    export HNC_DIR="$HNC_TEST_DIR"
    . "$HNC_REPO_ROOT/bin/hnc_clock.sh"
    . "$HNC_REPO_ROOT/bin/hnc_rule_seen.sh"
    hnc_rule_seen_table 1800000000
)
p="$HNC_TEST_DIR/data/rule_seen.v1"
if [ "$(seen_table)" = "- 0" ] &&
   printf 'v1\t1791000000\t1799999900\t2\n%s\t1799999800\n02:00:00:00:00:18\t1799980000\n' "$seen_mac" > "$p" &&
   table=$(seen_table) && [ "$table" = "- 1791000000
$seen_mac 1800000000
02:00:00:00:00:18 1799983600" ] &&
   printf 'bad\n' >> "$p" && ! table=$(seen_table) && [ -z "$table" ]; then
    test_pass
else
    test_fail "批量读取结果不一致，输出 $table"
fi

test_start "最近在线：整表 16384 行不得超出外部命令单参数预算"
if awk 'BEGIN{
        printf "v1\t1735689600\t1797000000\t16384\n"
        for(i=0;i<16384;i++) printf "ce:11:22:33:%02x:%02x\t1797000000\n",int(i/256),i%256
    }' > "$p" && seen_table > "$HNC_TEST_DIR/run/seen" &&
    awk 'NR==1 {if ($0!="- 1735689600") exit 1;next}
         {i=NR-2; if($0!=sprintf("ce:11:22:33:%02x:%02x 1797003600",int(i/256),i%256))exit 1}
         END{if(NR!=16385)exit 1}' "$HNC_TEST_DIR/run/seen"; then
    test_pass
else
    test_fail "大表输出丢失或截止时间错误"
fi
