package main

// v5.26 T4 · 「本月流量」与「月度配额」只留一个口径。
//
// 此前三处月用量各自统计: limitCtl(防火墙计数器 + DPI 下限, 计费月)、
// dpid alert 包 quota.go(sumByMAC DPI 历史, 自然月)、/api/usage_month
// (DPI 增量, 自然月) —— 用户在设备卡、配额进度条、告警里看到三个不同
// 数字。本文件把月用量的唯一权威定为 limitCtl(它对非模拟设备全量累加,
// 且是配额判定已用的口径), 全局告警与 API 都从它取数。

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"hnc.io/dpid/alert"
)

// globalQuotaOn 全局告警月度配额是否生效(读 alert 配置)。
func (c *limitCtl) globalQuotaOn() bool {
	return c.globalQuotaOnCached(false)
}

func (c *limitCtl) globalQuotaOnCached(useCache bool) bool {
	acfg := alert.NewConfig(c.hncDir)
	if useCache && c != nil && c.jsonCache != nil {
		raw, err := c.jsonCache.read(acfg.AlertsConfigPath)
		if err != nil {
			return false
		}
		root, _ := raw.(map[string]interface{})
		if root == nil {
			return false
		}
		if master, present := root["enabled"]; present && master != true {
			return false
		}
		mq, _ := root["monthly_quota"].(map[string]interface{})
		if mq == nil {
			return false
		}
		en, _ := mq["enabled"].(bool)
		lim, _ := toInt64(mq["limit_bytes"])
		return en && lim > 0
	}
	uc := alert.LoadConfig(acfg.AlertsConfigPath)
	return uc.Enabled && uc.MonthlyQuota.Enabled && uc.MonthlyQuota.LimitBytes > 0
}

// NoteUsageMonthRequest 记录 /api/usage_month 被请求过: 之后 limitUsageMonthKeep 内
// tick 会计算 DPI 下限(histMon), 供该接口与全局配额告警取数。本计费月还没算过时
// 让下一轮 tick 立刻算(否则要等 limitHistEvery 的下一个刷新点, 期间接口一直走回退)。
func (c *limitCtl) NoteUsageMonthRequest() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.usageMonthAt = time.Now()
	if c.histMonKey == "" {
		c.histAt = time.Time{}
	}
	c.mu.Unlock()
}

// monthUsageLocked 返回本计费月每设备总量。独立来源先在各自分段内择高，再逐设备汇总。
// 自有累加的 MonthKey 不是本计费月时视为 0, 且仅当计费月标签和起点都匹配时合并
// DPI 历史下限, 防止跨月首轮混入上月值。调用方持 mu。
func (c *limitCtl) monthUsageLocked(ms time.Time) map[string]uint64 {
	return c.monthTotalsLocked(ms, c.st.BillingDay)
}

func (c *limitCtl) monthTotalsLocked(ms time.Time, billingDay int) map[string]uint64 {
	key := newUsageMonthKey(ms, billingDay)
	monKey := key.label
	useHist := c.historyMonthCurrent(monKey, ms)
	credits := c.histCredits
	if !useHist && len(c.st.Handoffs) > 0 {
		credits = c.st.ownership(nil, true).credits(newPolicyHistory(), ms, key, nil)
	}
	out := map[string]uint64{}
	for mac, s := range c.st.Devices {
		var own, history quotaAmount
		u := s.Usage
		u.repriceMonth(key, c.st.BillingDay)
		if u.MonthKey == monKey {
			own.month, own.split, _ = u.monthAt(ms.Unix())
			floor := u.historyAt(ms.Unix(), 0)
			history.month = floor.RX + floor.TX
		}
		if useHist {
			history.month = max(history.month, c.histMon[mac])
		}
		out[mac] = credits[mac].combined(own, history).month
	}
	for mac, credit := range credits {
		if _, ok := out[mac]; !ok && (credit.selected.month > 0 || credit.continued.month > 0) {
			var h quotaAmount
			if useHist {
				h.month = c.histMon[mac]
			}
			out[mac] = credit.combined(quotaAmount{}, h).month
		}
	}
	if useHist {
		// limitCtl 尚无状态的设备(刚出现在 DPI 历史里): 用 DPI 合计
		for mac, v := range c.histMon {
			if v > out[mac] {
				out[mac] = v
			}
		}
	}
	return out
}

// MonthUsage 本计费月每设备 rx+tx 合计(字节), 只读线程安全。
// v5.26 T4: 月用量的唯一权威出口(全局配额告警与 /api/usage_month 同源)。
func (c *limitCtl) MonthUsage() map[string]uint64 {
	if c == nil {
		return nil
	}
	billingDay := c.readBillingDay()
	if billingDay == 0 {
		return nil
	}
	now, _ := clockReportAt(c.hncDir, time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.monthTotalsLocked(billingPeriodStart(now, billingDay), billingDay)
}

// MonthUsageSplit 与 MonthUsage 同源, 但保留所选权威来源的 rx/tx 拆分:
// 每段按合计整体二选一(自有累加 或 DPI 合计), 拆分来自同一来源,
// 保证 rx+tx 恰等于 MonthUsage 的合计(配额进度条与设备卡数字一致)。
// ok=false 表示本计费月的 DPI 下限还没算过(刚安装/刚开启, tick 未跑),
// 调用方应回退到直接扫 DPI 文件的旧路径。
func (c *limitCtl) MonthUsageSplit() (devices map[string]rxTxPair, periodStart time.Time, oldest int64, ok bool) {
	if c == nil {
		return nil, time.Time{}, 0, false
	}
	billingDay := c.readBillingDay()
	if billingDay == 0 {
		return nil, time.Time{}, 0, false
	}
	now, _ := clockReportAt(c.hncDir, time.Now())
	ms := billingPeriodStart(now, billingDay)
	c.mu.Lock()
	defer c.mu.Unlock()
	monKey := newUsageMonthKey(ms, billingDay)
	if !c.historyMonthCurrent(monKey.label, ms) {
		return nil, ms, 0, false
	}
	devices, _, _ = c.monthUsageSplitLocked(monKey, c.histMonSplit, c.histCredits)
	return devices, ms, c.histOldest, true
}

// 日期标签在换区前后可能相同，计费月还需要实际起点。
type usageMonthKey struct {
	label      string
	start      int64
	billingDay int
	loc        *time.Location
}

// 调用方持有 c.mu。冷启动和定时刷新采用相同的整份来源比较。
func (c *limitCtl) monthUsageSplitLocked(monKey usageMonthKey, history map[string]rxTxPair, credits map[string]quotaCredit) (map[string]rxTxPair, []string, string) {
	var gap string
	out := map[string]rxTxPair{}
	var unknown []string
	put := func(mac string, best quotaAmount) {
		if !best.hasSplit() {
			// 旧协议按两个方向相加，缺拆分时仍须保留总量并显式提示。
			unknown = append(unknown, mac)
			best.split = rxTxPair{best.month, 0}
		}
		out[mac] = best.split
	}
	for mac, s := range c.st.Devices {
		var own rxTxPair
		var ownSum uint64
		measured := false
		u := s.Usage
		u.repriceMonth(monKey, c.st.BillingDay)
		if u.MonthKey == monKey.label {
			ownSum, own, measured = u.monthAt(monKey.start)
			if u.MonthGap != "" && (gap == "" || u.MonthGap == unverifiedPeriod) {
				gap = u.MonthGap
			}
		}
		hs, hasHistory := history[mac]
		best := credits[mac].combined(quotaAmount{month: ownSum, split: own}, historyAmount(0, hs))
		if !hasHistory && best.month == 0 && !measured {
			continue
		}
		put(mac, best)
	}
	for mac, credit := range credits {
		if credit.monthMissing {
			gap = unverifiedPeriod
		}
		if _, ok := out[mac]; !ok && (credit.selected.month != 0 || credit.continued.month != 0) {
			put(mac, credit.combined(quotaAmount{}, historyAmount(0, history[mac])))
		}
	}
	for mac, hs := range history {
		if _, seen := out[mac]; !seen {
			out[mac] = hs
		}
	}
	slices.Sort(unknown)
	return out, unknown, gap
}

// checkGlobalQuotaLocked 全局告警月度配额(从 dpid alert 包的
// detectMonthlyQuota 迁来): 对没有设备级月配额的设备, 用权威月用量与
// alert 配置里的 monthly_quota 比较, 生成 kind=monthly_quota 告警。
// ID/Detail 文案/档位沿用 quota.go 的写法; 去重用状态里的
// GlobalAlertWarn/GlobalAlertOver(存计费月 key, 跨月自动重置)。
// 返回本轮是否需要系统通知。所有站内记录独立保存，系统通知在释放 c.mu 后合并发出。
func (c *limitCtl) checkGlobalQuotaLocked(monKey string, ms time.Time, now time.Time) bool {
	return c.checkGlobalQuotaCachedLocked(&policyPeriod{monthKey: monKey, month: ms, now: now}, false)
}

func (c *limitCtl) checkGlobalQuotaCachedLocked(p *policyPeriod, useCache bool) bool {
	monKey, ms, now := p.monthKey, p.month, p.now
	if useCache && !c.globalQuotaOnCached(true) {
		return false
	}
	acfg := alert.NewConfig(c.hncDir)
	uc := alert.LoadConfig(acfg.AlertsConfigPath)
	q := uc.MonthlyQuota
	if !q.Enabled || q.LimitBytes <= 0 || !uc.Enabled {
		return false
	}
	used := c.monthUsageLocked(ms)
	limit := uint64(q.LimitBytes)
	// 向上取整到首个达标字节，配置上限 10 TiB，乘百分数不会溢出。
	warnBytes := (limit*uint64(q.WarnAtPct) + 99) / 100
	monthLabel := ms.Format("2006-01")
	var pending bool
	for mac, u := range used {
		if limitSkipMAC(mac) || u < warnBytes {
			continue
		}
		mac = strings.ToLower(mac)
		// 有设备级月配额的设备不重复发全局告警(设备配额自己会告警)
		if pol := c.policies[mac]; pol != nil && pol.Quota != nil && pol.Quota.MonthlyGB > 0 {
			continue
		}
		// 选择档位时确定对应的计费月去重表。先去重再查主机名，写入成功后再更新同一张表。
		kind, alerted := "warn", &c.st.GlobalAlertWarn
		if u >= limit {
			kind, alerted = "over", &c.st.GlobalAlertOver
		}
		if (*alerted)[mac] == monKey {
			continue
		}
		hostname := alert.LookupHostname(acfg.DevicesJSON, mac)
		if hostname == "" {
			hostname = mac
		}
		var detail string
		if kind == "over" {
			detail = fmt.Sprintf("%s 本月已用 %s, 超出配额 %s", hostname, alert.FormatBytes(u), alert.FormatBytes(limit))
		} else {
			detail = fmt.Sprintf("%s 本月已用 %s, 达到配额 %s 的 %d%%", hostname, alert.FormatBytes(u), alert.FormatBytes(limit), q.WarnAtPct)
		}
		a := alert.Alert{
			// 重启可能跨小时，编号与账本共用完整结算起始日，预警和超额各算一次。
			ID:     fmt.Sprintf("monthly_quota%s_%s_%s", kind, strings.ReplaceAll(mac, ":", ""), strings.ReplaceAll(monKey, "-", "")),
			Ts:     now.Unix(),
			Kind:   "monthly_quota",
			MAC:    mac,
			Detail: detail,
			Extra: map[string]interface{}{
				"used_bytes":  u,
				"limit_bytes": limit,
				"pct":         float64(u) / float64(limit) * 100,
				"month":       monthLabel,
				"warn_level":  kind,
			},
		}
		added, err := alert.AppendQuota(acfg, &p.quotaAlerts, a)
		if err != nil {
			continue
		}
		if *alerted == nil {
			*alerted = map[string]string{}
		}
		(*alerted)[mac] = monKey
		c.dirty = true
		// 保留原有月度预警的免打扰检查。所有档位还须服从系统通知统一开关与静默时段。
		if added && (kind == "over" || !alert.InQuietHours(now, uc.UnknownDevice)) {
			pending = true
		}
	}
	return pending
}
