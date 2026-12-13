// action_v512.go — v5.12 补齐的功能接口:
//   - hotspot_schedule_set: 定时开关热点 / 只在充电时开热点(执行见 bin/hotspot_schedule.sh)
//   - stale_ttl_set:        离线设备规则的自动清理天数(执行见 bin/cleanup_stale_rules.sh)
//   - GET /api/usage_month: 每台设备本自然月的流量(与月度配额告警同一数据源)

package main

import (
	"bufio"
	"encoding/json"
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
	out        map[string]interface{}
}

var usageCache usageCacheT

func invalidateUsageCache() {
	usageCache.mu.Lock()
	usageCache.out = nil
	usageCache.at = time.Time{}
	usageCache.billingDay = 0
	usageCache.periodUnix = 0
	usageCache.mu.Unlock()
}

// apiUsageMonth 汇总本计费月每台设备 rx/tx。
// v5.26 T4: 数据源改为 limitCtl.MonthUsage(与设备配额进度条、全局月度
// 配额告警同一口径 —— max(防火墙计数器累加, DPI 历史下限)), 周期随
// 计费日; 顶层新增 period_start。limitCtl 尚无数据(刚安装, DPI 下限
// 还没算过)的设备回退到直接扫 run/stats.YYYYMMDD.jsonl 的旧路径。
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
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false, "error": "billing_unavailable", "detail": "结算日配置不可读，月用量暂不可用"})
		return
	}
	start := billingPeriodStart(now, billingDay)

	usageCache.mu.Lock()
	defer usageCache.mu.Unlock()
	if usageCache.out != nil && (usageCache.hncDir != s.hncDir || usageCache.billingDay != billingDay || usageCache.periodUnix != start.Unix()) {
		usageCache.out = nil
		usageCache.at = time.Time{}
		invalidateJSONCaches(puConfigPath(s.hncDir))
		s.limitCtl.Poke()
	}
	if usageCache.out != nil && time.Since(usageCache.at) < 60*time.Second {
		writeJSON(w, http.StatusOK, s.simMergeUsageMonth(usageCache.out)) // 模拟环境; 关闭时原样
		return
	}

	// 权威口径: limitCtl(计费月)
	devices, periodStart, oldest, ok := s.limitCtl.MonthUsageSplit()
	if ok && periodStart.Unix() == start.Unix() {
		out := map[string]interface{}{
			"month":        now.Format("2006-01"),
			"since":        periodStart.Unix(),
			"period_start": periodStart.Unix(),
			"oldest_data":  oldest,
			"devices":      devices,
		}
		usageCache.out, usageCache.at = out, now
		usageCache.hncDir, usageCache.billingDay, usageCache.periodUnix = s.hncDir, billingDay, periodStart.Unix()
		writeJSON(w, http.StatusOK, s.simMergeUsageMonth(out))
		return
	}
	// 回退: limitCtl 本计费月的 DPI 下限还没算过(刚安装 / 刚改计费日), 直接扫 DPI 合计。
	// 周期同样按最新计费日起算 —— 回退只换数据源, 不换口径(否则同一张卡忽而自然月忽而计费月)。
	type acc struct {
		RX uint64 `json:"rx"`
		TX uint64 `json:"tx"`
	}
	per := map[string]*acc{}
	oldest = int64(0)
	resolve := macAliasResolver(s.hncDir) // v5.21: 合并过的旧 MAC 历史算到新 MAC 上
	for _, dk := range dayFileKeys(start, now) {
		statsPath, ok := resolveStatsJSONLPath(s.hncDir, dk)
		if !ok || statsPath == "" {
			continue
		}
		f, err := os.Open(statsPath)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var row struct {
				T   int64  `json:"t"`
				MAC string `json:"mac"`
				TX  uint64 `json:"tx"`
				RX  uint64 `json:"rx"`
			}
			if json.Unmarshal(sc.Bytes(), &row) != nil || row.MAC == "" {
				continue
			}
			if row.T < start.Unix() || row.T > now.Unix() {
				continue
			}
			if oldest == 0 || row.T < oldest {
				oldest = row.T
			}
			m := resolve(row.MAC)
			if per[m] == nil {
				per[m] = &acc{}
			}
			per[m].RX += row.RX
			per[m].TX += row.TX
		}
		f.Close()
	}
	out := map[string]interface{}{
		"month":        now.Format("2006-01"),
		"since":        start.Unix(),
		"period_start": start.Unix(), // v5.26 T4: 回退路径同为计费月起点
		"oldest_data":  oldest,       // 若明显晚于 since, 说明月初的数据已被清理(前端据此提示"不完整")
		"devices":      per,
	}
	writeJSON(w, http.StatusOK, s.simMergeUsageMonth(out))
}
