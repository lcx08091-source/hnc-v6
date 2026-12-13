#!/system/bin/sh
# v5.26 T4: 月用量只留 limitCtl 一个口径。

test_start "quota_global: dpid alert 包的月度配额检测已移除"
[ ! -f "$HNC_REPO_ROOT/src/dpid/alert/quota.go" ] \
  && ! grep -q 'detectMonthlyQuota' "$HNC_REPO_ROOT/src/dpid/alert/alert.go" \
  && ! grep -q 'detectMonthlyQuota' "$HNC_REPO_ROOT/src/dpid/alert/anomaly_test.go" && test_pass || test_fail "alert 包仍含月度配额检测"

test_start "quota_global: limitCtl 提供 MonthUsage 权威出口"
grep -q 'func (c \*limitCtl) MonthUsage()' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global.go" \
  && grep -q 'func (c \*limitCtl) MonthUsageSplit' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global.go" \
  && grep -q 'func (c \*limitCtl) checkGlobalQuotaLocked' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global.go" \
  && grep -q 'GlobalAlertWarn' "$HNC_REPO_ROOT/daemon/hnc_httpd/limit_policy.go" \
  && grep -q 'GlobalAlertOver' "$HNC_REPO_ROOT/daemon/hnc_httpd/limit_policy.go" && test_pass || test_fail "limitCtl 权威出口缺失"

test_start "quota_global: tick 的 DPI 下限条件含全局配额与 usage_month 请求"
grep -Fq 'globalOn := c.globalQuotaOnCached(sameDay && !hasPol)' "$HNC_REPO_ROOT/daemon/hnc_httpd/limit_policy.go" \
  && grep -Fq 'c.refreshHistoryLocked(now, ds, ms, dayKey, monKey, len(c.policies) > 0 || globalOn || now.Sub(c.usageMonthAt) < limitUsageMonthKeep)' "$HNC_REPO_ROOT/daemon/hnc_httpd/limit_policy.go" \
  && grep -q 'const limitUsageMonthKeep = 30 \* time.Minute' "$HNC_REPO_ROOT/daemon/hnc_httpd/limit_policy.go" \
  && grep -q 'func (c \*limitCtl) NoteUsageMonthRequest' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global.go" \
  && grep -q 'NoteUsageMonthRequest()' "$HNC_REPO_ROOT/daemon/hnc_httpd/action_v512.go" && test_pass || test_fail "tick 条件未扩展"

# 控制器与 HTTP 都在取快照时持有 mu，不能重复获取公开方法的非重入锁。
# 冷读、热读及公开方法必须使用同一个有锁合计函数，数值由真实 HTTP 用例校验。
test_start "quota_global: usage_month 的冷读和热读与计费月权威拆分同源"
grep -q 'period_start' "$HNC_REPO_ROOT/daemon/hnc_httpd/action_v512.go" \
  && grep -Fq 'c.monthUsageSplitLocked(monKey, c.histMonSplit)' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global.go" \
  && grep -Fq 'c.monthUsageSplitLocked(monKey, c.histMonSplit)' "$HNC_REPO_ROOT/daemon/hnc_httpd/action_v512.go" \
  && grep -Fq 'c.monthUsageSplitLocked(monKey, devices)' "$HNC_REPO_ROOT/daemon/hnc_httpd/action_v512.go" \
  && grep -Fq 'TestPolicyHistory620ColdAndWarmContract' "$HNC_REPO_ROOT/daemon/hnc_httpd/limit_policy_history620_linux_test.go" \
  && test_pass || test_fail "usage_month 未复用权威合计"

test_start "quota_global: 设置页文案改为计费月口径"
grep -q '按计费日起算' "$HNC_REPO_ROOT/webroot/js/settings_panel.js" && test_pass || test_fail "settings_panel.js 文案未改"

test_start "quota_global: 单测覆盖五种场景"
grep -q 'TestGlobalQuotaWarnOverNoDevicePolicy' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global_test.go" \
  && grep -q 'TestGlobalQuotaSkipsDeviceWithQuota' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global_test.go" \
  && grep -q 'TestGlobalQuotaNewMonthResets' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global_test.go" \
  && grep -q 'TestMonthUsageAndFallback' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global_test.go" \
  && grep -q 'TestMonthUsagePrefersBiggerSource' "$HNC_REPO_ROOT/daemon/hnc_httpd/quota_global_test.go" && test_pass || test_fail "单测缺失"
