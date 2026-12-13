package main

import (
	"context"
	"os"
	"sort"
	"strings"
	"time"
)

// 防火墙和 DPI 必须按整份来源选取上下行。冷启动和控制器路径复用相同的 JSON 字段。
type rxTxPair struct {
	RX uint64 `json:"rx"`
	TX uint64 `json:"tx"`
}

// 日/月历史共用同一次快照读取，避免两个周期看见不一致的半批提交。
// 异常文件只影响它覆盖的周期，已核实的其他记录仍是可信下限。
type policyHistory struct {
	day      map[string]uint64
	month    map[string]rxTxPair
	oldest   int64
	issue    string
	dayIssue bool
}

func newPolicyHistory() policyHistory {
	return policyHistory{day: make(map[string]uint64), month: make(map[string]rxTxPair)}
}

func (h *policyHistory) note(reason string, today bool) {
	if reason == "" {
		return
	}
	if h.issue == "" {
		h.issue = reason
	}
	h.dayIssue = h.dayIssue || today
}

func readPolicyHistory(ctx context.Context, dir string, from, day, to time.Time, aliases map[string]string) policyHistory {
	h := newPolicyHistory()
	if !to.After(from) {
		return h
	}
	end := to.Add(-time.Nanosecond)
	if reason := historyWriterStatus(dir, from.Unix(), end.Unix()); reason != "" {
		h.note(reason, historyWriterStatus(dir, day.Unix(), end.Unix()) != "")
	}
	today := make(map[string]bool)
	for _, dk := range dayFileKeys(day, end) {
		today[dk] = true
	}
	keys := dayFileKeys(from, end)
	// 默认 32 天约 13 MiB。预算按整个计费周期计算，从最近一天读起，
	// 保留较忙的单日；超限只承认完整行，并返回可重试的部分状态。
	budget := int64(128 << 20)
	for i := len(keys) - 1; i >= 0; i-- {
		dk := keys[i]
		if ctx.Err() != nil {
			h.note("cancelled", today[dk])
			break
		}
		path, err := statsHistoryPath(dir, dk)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			h.note("read_failed", today[dk])
			continue
		}
		if budget <= 0 {
			h.note("truncated", today[dk])
			continue
		}
		reason := walkHistoryBudget(path, &budget, 1<<20, func(row histRow) bool {
			if ctx.Err() != nil {
				return false
			}
			if row.Ts <= 0 {
				h.note("invalid_row", today[dk])
				return true
			}
			if row.Ts < from.Unix() || row.Ts >= to.Unix() {
				return true
			}
			inDay := row.Ts >= day.Unix()
			mac := strings.ToLower(row.MAC)
			if !macRE.MatchString(mac) {
				h.note("invalid_row", inDay)
				return true
			}
			if limitSkipMAC(mac) {
				return true
			}
			mac = resolveMACAlias(aliases, mac)
			if limitSkipMAC(mac) {
				return true
			}
			p, ok := h.month[mac]
			if !ok && len(h.month) >= 32768 {
				h.note("truncated", inDay)
				return true
			}
			remaining := ^uint64(0) - p.RX - p.TX
			if row.RX > remaining || row.TX > remaining-row.RX {
				h.note("invalid_row", inDay)
				return true
			}
			if h.oldest == 0 || row.Ts < h.oldest {
				h.oldest = row.Ts
			}
			if inDay {
				h.day[mac] += row.RX + row.TX
			}
			h.month[mac] = rxTxPair{p.RX + row.RX, p.TX + row.TX}
			return true
		})
		h.note(reason, today[dk])
	}
	return h
}

func sumStatsHistory(dir string, from, to time.Time) map[string]uint64 {
	h := readPolicyHistory(context.Background(), dir, from, from, to, loadMACAliases(dir))
	return h.day
}

// 配额下限按设备的实际来源集合保存。合法空表表示主动解绑，不能与
// 有绑定记录时突然丢失的文件混淆。调用者持有控制器锁。
func (c *limitCtl) needsAliasTableLocked() bool {
	if len(c.histAliases) != 0 {
		return true
	}
	for _, s := range c.st.Devices {
		if s.Usage.HistSources != "" && (s.Usage.HistDay > 0 || s.Usage.HistMonthRx > 0 || s.Usage.HistMonthTx > 0) {
			return true
		}
	}
	return false
}

func historySources(aliases map[string]string) map[string]string {
	sources := make(map[string][]string)
	for old := range aliases {
		mac := resolveMACAlias(aliases, old)
		sources[mac] = append(sources[mac], old)
	}
	tags := make(map[string]string, len(sources))
	for mac, old := range sources {
		sort.Strings(old)
		tags[mac] = strings.Join(old, ",")
	}
	return tags
}

// 老版本可能没有持久化历史下限。仅在同周期有超额回执、当前规则仍与
// 那次配额目标完全相同，且有历史读取故障时，暂保留已执行的约束。
// 不由坏行新建封锁，不重发告警，不影响清除、跨期和明确的手动变更。
func keepConfirmedQuota(s *ctlDevState, q *quotaPolicy, dayKey, monthKey string, dayIssue bool, now time.Time) bool {
	if !s.Adopted || s.Applying != nil || s.LastDesired != s.LastObserved || s.LastObserved == s.Base {
		return false
	}
	daily := dayIssue && q.DailyGB > 0 && s.AlertedDay == dayKey && s.Usage.HistDay == 0
	monthly := q.MonthlyGB > 0 && s.AlertedMonth == monthKey && s.Usage.HistMonthRx == 0 && s.Usage.HistMonthTx == 0
	if !daily && !monthly {
		return false
	}
	previous := effectiveRule(s.Base, quotaVerdictOf(q, true), nil, now)
	return previous.Reason == "quota" && previous.Rule == s.LastObserved
}
