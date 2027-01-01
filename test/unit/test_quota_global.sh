#!/system/bin/sh
# 月用量的对外入口。保留跨组件约束，数值、账期和触发条件由真实用例核验。

test_start "quota_global: dpid alert 包的月度配额检测已移除"
[ ! -f "$HNC_REPO_ROOT/src/dpid/alert/quota.go" ] \
  && ! grep -q 'detectMonthlyQuota' "$HNC_REPO_ROOT/src/dpid/alert/alert.go" \
  && ! grep -q 'detectMonthlyQuota' "$HNC_REPO_ROOT/src/dpid/alert/anomaly_test.go" && test_pass || test_fail "alert 包仍含月度配额检测"

test_start "quota_global: 设置页文案改为计费月口径"
grep -q '按计费日起算' "$HNC_REPO_ROOT/webroot/js/settings_panel.js" && test_pass || test_fail "settings_panel.js 文案未改"

# 一次执行，逐项查看顶层结果。缺失用例、跳过和仅完成编译都不能算通过。
_quota_cases='TestGlobalQuotaWarnOverNoDevicePolicy TestGlobalQuotaSkipsDeviceWithQuota TestGlobalQuotaNewMonthResets TestMonthUsageAndFallback TestMonthUsagePrefersBiggerSource TestUsageMonthRequestTriggersHist TestPolicyHistory620ColdAndWarmContract TestMergeQuotaMixedCounters TestMergeQuotaRepeatedSplit'
_quota_go=${_hnc_go:-$(command -v go 2>/dev/null)}
_quota_pattern=$(printf '%s' "$_quota_cases" | tr ' ' '|')
test_start "quota_global: 执行月账、全局告警和设备合并回归"
if [ -z "$_quota_go" ]; then
    test_fail "需要宿主 Go 来运行月账回归"
elif _quota_log=$(cd "$HNC_REPO_ROOT/daemon/hnc_httpd" && "$_quota_go" test -count=1 -v -run "^($_quota_pattern)$" . 2>&1); then
    test_pass
    for _case in $_quota_cases; do
        test_start "quota_global: $_case"
        if printf '%s\n' "$_quota_log" | grep -q "^--- PASS: $_case ("; then
            test_pass
        else
            test_fail "指定的月账行为未通过"
        fi
    done
else
    printf '%s\n' "$_quota_log"
    test_fail "月账回归执行失败"
fi
