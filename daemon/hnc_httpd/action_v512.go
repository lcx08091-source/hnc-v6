// action_v512.go — v5.12 补齐的功能接口:
//   - hotspot_schedule_set: 定时开关热点 / 只在充电时开热点(执行见 bin/hotspot_schedule.sh)
//   - stale_ttl_set:        离线设备规则的自动清理天数(执行见 bin/cleanup_stale_rules.sh)
//   - GET /api/usage_month: 每台设备本计费周期的流量(与月度配额告警同一数据源)

package main

import (
	"context"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var hhmmRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func actionHotspotScheduleSet(hncDir string, p map[string]string) actionResp {
	for _, k := range []string{"time_enable", "charging_only"} {
		if v, ok := p[k]; ok && v != "true" && v != "false" {
			return actionResp{OK: false, Error: "bad params", Detail: k + " must be true/false"}
		}
	}
	for _, k := range []string{"start", "end"} {
		if v, ok := p[k]; ok && !hhmmRe.MatchString(v) {
			return actionResp{OK: false, Error: "bad params", Detail: k + " must be HH:MM"}
		}
	}
	if p["time_enable"] == "true" && (p["start"] == "" || p["end"] == "") {
		return actionResp{OK: false, Error: "bad params", Detail: "start and end required when time_enable=true"}
	}
	fields := make(map[string]any)
	for _, pair := range [][2]string{{"start", "hotspot_time_start"}, {"end", "hotspot_time_end"},
		{"time_enable", "hotspot_time_enable"}, {"charging_only", "hotspot_charging_only"}} {
		if v, ok := p[pair[0]]; ok {
			if pair[0] == "start" || pair[0] == "end" {
				fields[pair[1]] = v
			} else {
				fields[pair[1]] = v == "true"
			}
		}
	}
	result := saveHotspotFields(hncDir, fields)
	if !result.OK {
		return result
	}
	// 只重置边沿状态。下一轮 watchdog 才会记录新规则，不立刻开关热点。
	if !resetHotspotScheduleEdge(hncDir) {
		return actionResp{
			Error: "schedule reset failed", Detail: "定时配置已保存，上次判定记录未重置，请检查运行目录",
			Status: actionStatusPartial,
		}.withStep("config", actionStepVerified).withStep("schedule", actionStepFailed)
	}
	return result.withStep("schedule", actionStepVerified)
}

// 固定本次打开的目录，避免路径切换或不规则文件导致误删其他资源。
func resetHotspotScheduleEdge(dir string) bool {
	path := filepath.Join(dir, "run")
	root, err := os.OpenRoot(path)
	if err != nil {
		return false
	}
	defer root.Close()
	if !sameV6LockDir(root, path) {
		return false
	}
	const name = "hotspot_schedule.last"
	st, err := root.Lstat(name)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	if err := root.Remove(name); err != nil && !os.IsNotExist(err) {
		return false
	}
	_, err = root.Lstat(name)
	return os.IsNotExist(err) && sameV6LockDir(root, path)
}

func actionStaleTTLSet(hncDir string, p map[string]string) actionResp {
	n, err := strconv.Atoi(strings.TrimSpace(p["days"]))
	if err != nil || n < 0 || n > 3650 {
		return actionResp{OK: false, Error: "bad params", Detail: "days must be 0-3650 (0 = never)"}
	}
	if err := rulesStore.SetTop(hncDir, "stale_rule_ttl_days", n); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: strings.TrimSpace(err.Error())}
	}
	rulesStore.Invalidate(hncDir)
	return actionResp{OK: true}
}

// ── /api/usage_month ─────────────────────────────────────────

type usageCacheT struct {
	mu         sync.Mutex
	at         time.Time
	hncDir     string
	billingDay int
	periodUnix int64
	revision   uint64
	owner      *limitCtl
	out        map[string]interface{}
}

var usageCache usageCacheT

func invalidateUsageCache() {
	usageCache.mu.Lock()
	usageCache.out = nil
	usageCache.at = time.Time{}
	usageCache.owner = nil
	usageCache.billingDay = 0
	usageCache.periodUnix = 0
	usageCache.mu.Unlock()
}

// apiUsageMonth 汇总本计费月每台设备 rx/tx。
// v5.26 T4: 数据源改为 limitCtl.MonthUsage(与设备配额进度条、全局月度
// 配额告警同一口径 —— max(防火墙计数器累加, DPI 历史下限)), 周期随
// 计费日; 顶层新增 period_start。limitCtl 尚无数据(刚安装, DPI 下限
// 还没算过)的设备回退到按当前周期读取已提交的 DPI 历史。
// 结果缓存 60 秒; 一旦计费日(billing_day)或周期起点变化立即清空缓存重算。
func (s *server) apiUsageMonth(w http.ResponseWriter, r *http.Request) {
	s.limitCtl.NoteUsageMonthRequest() // 5 分钟内 tick 会算 DPI 下限
	now := time.Now()
	var billingDay int
	if s.limitCtl != nil {
		billingDay = s.limitCtl.readBillingDay()
	} else {
		billingDay = readBillingSnapshot(s.hncDir, nil, "").day
	}
	if billingDay == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "billing_unavailable", "available": false, "data_status": "unavailable", "detail": "结算日配置不可读，月用量暂不可用"})
		return
	}
	start := billingPeriodStart(now, billingDay)

	out := s.usageMonthSnapshot(r.Context(), now, start, billingDay)
	if out["available"] != true {
		setNoStore(w)
		writeJSON(w, http.StatusServiceUnavailable, out)
		return
	}
	writeJSON(w, http.StatusOK, s.simMergeUsageMonth(out, now, start))
}

// 缓存仅限同一控制器、结算周期、别名及历史代次的健康结果。
// 读取中断或配置尚待重算时不缓存，HTTP 客户端的写阻塞也不会占用缓存锁。
func (s *server) usageMonthSnapshot(ctx context.Context, now, start time.Time, billingDay int) map[string]interface{} {
	usageCache.mu.Lock()
	defer usageCache.mu.Unlock()
	c := s.limitCtl
	if usageCache.out != nil && (usageCache.hncDir != s.hncDir || usageCache.billingDay != billingDay || usageCache.periodUnix != start.Unix() || usageCache.owner != c) {
		usageCache.out = nil
		usageCache.owner = nil
		invalidateJSONCaches(puConfigPath(s.hncDir))
		c.Poke()
	}
	monKey := usageMonthKey{start.Format(time.DateOnly), start.Unix()}
	aliases, present, err := cachedMACAliases(s.hncDir)
	aliasFailed := err != nil
	var devices map[string]rxTxPair
	var missingSplit []string
	var oldest int64
	var issue string
	var revision uint64
	if c != nil {
		c.mu.Lock()
		aliasFailed = aliasFailed || !present && c.needsAliasTableLocked()
		if !aliasFailed && c.historyMonthCurrent(monKey.label, start) && c.histIssue != "aliases_unavailable" && maps.Equal(aliases, c.histAliases) {
			revision = c.histRevision
			age := now.Sub(usageCache.at)
			if usageCache.out != nil && revision == usageCache.revision && age >= 0 && age < time.Minute {
				c.mu.Unlock()
				return usageCache.out
			}
			devices, missingSplit = c.monthUsageSplitLocked(monKey, c.histMonSplit)
			oldest, issue = c.histOldest, c.histIssue
		}
		c.mu.Unlock()
	}
	warm := devices != nil
	if !warm {
		// 刚安装、重启、重新绑定、刚改计费日均可能先于下一个 tick。
		h := newPolicyHistory()
		if aliasFailed {
			h.note("aliases_unavailable", true)
		} else {
			h = readPolicyHistory(ctx, s.hncDir, start, localDayStart(now), now.Add(time.Second), aliases)
		}
		oldest, issue = h.oldest, h.issue
		devices = h.month
		if c != nil {
			tags := historySources(aliases)
			c.mu.Lock()
			for mac, st := range c.st.Devices {
				u := st.Usage
				if u.MonthKey != monKey.label || !aliasFailed && (u.HistSources != tags[mac] || resolveMACAlias(aliases, mac) != mac) {
					continue
				}
				p, seen := devices[mac]
				if u.monthCounterOutside(monKey.start) && !seen && issue == "" {
					issue = unverifiedPeriod
				}
				if u.monthFloorOutside(start.Unix()) {
					if !seen && issue == "" {
						issue = unverifiedPeriod
					}
					continue
				}
				if u.HistMonthRx+u.HistMonthTx > p.RX+p.TX {
					devices[mac] = rxTxPair{u.HistMonthRx, u.HistMonthTx}
				}
			}
			devices, missingSplit = c.monthUsageSplitLocked(monKey, devices)
			c.mu.Unlock()
		}
	}
	sampled := len(devices) > 0
	if issue != "" && oldest == 0 {
		sampled = false
		for _, p := range devices {
			if p.RX > 0 || p.TX > 0 {
				sampled = true
				break
			}
		}
	}
	if !sampled && issue != "" {
		return map[string]any{
			"ok": false, "available": false, "data_status": "unavailable", "history_reason": issue,
			"error": "统计记录暂时不可用，请检查数据文件或稍后重试。",
		}
	}

	out := map[string]any{
		"ok": true, "available": true, "data_status": statsDataStatus(issue != "", sampled), "history_reason": issue,
		"month": now.Format("2006-01"), "since": start.Unix(), "period_start": start.Unix(), "oldest_data": oldest, "devices": devices,
	}
	if len(missingSplit) > 0 {
		out["split_unavailable"] = missingSplit
	}
	if warm && issue == "" {
		usageCache.out, usageCache.at = out, now
		usageCache.owner, usageCache.revision = c, revision
		usageCache.hncDir, usageCache.billingDay, usageCache.periodUnix = s.hncDir, billingDay, start.Unix()
	}
	return out
}
