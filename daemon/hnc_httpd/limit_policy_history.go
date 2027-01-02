package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"hnc.io/dpid/output"
)

const policyHistoryBudget = int64(128 << 20)

// 防火墙和 DPI 必须按整份来源选取上下行。冷启动和控制器路径复用相同的 JSON 字段。
type rxTxPair struct {
	RX uint64 `json:"rx"`
	TX uint64 `json:"tx"`
}

// 日/月历史共用同一次快照读取，避免两个周期看见不一致的半批提交。
// 异常文件只影响它覆盖的周期，已核实的其他记录仍是可信下限。
type policyHistory struct {
	before   map[int]*policyHistory // 按同一设备的移交顺序分段，各段仍按 MAC 分账
	day      map[string]uint64
	month    map[string]rxTxPair
	first    map[string]int64 // 该设备月下限中首笔非零增量的实际时间
	last     map[string]int64 // 末笔非零增量的实际时间
	oldest   int64
	issue    string
	dayIssue bool
}

func newPolicyHistory() policyHistory {
	return policyHistory{day: make(map[string]uint64), month: make(map[string]rxTxPair), first: make(map[string]int64), last: make(map[string]int64)}
}

func (h *policyHistory) period(i int) *policyHistory {
	if h.before == nil {
		h.before = make(map[int]*policyHistory)
	}
	if h.before[i] == nil {
		part := newPolicyHistory()
		h.before[i] = &part
	}
	return h.before[i]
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
	return readOwnedHistory(ctx, dir, from, day, to, quotaOwnership{legacy: aliases})
}
func readOwnedHistory(ctx context.Context, dir string, from, day, to time.Time, q quotaOwnership) policyHistory {
	h := newPolicyHistory()
	if !to.After(from) {
		return h
	}
	end := to.Add(-time.Nanosecond)
	if q.unconfirmed > 0 && q.unconfirmed >= from.Unix() {
		h.note("handoff_unverified", q.unconfirmed >= day.Unix())
	}
	h.note(historyWriterIssues(dir, from.Unix(), day.Unix(), end.Unix()))
	today := make(map[string]bool)
	for _, dk := range dayFileKeys(day, end) {
		today[dk] = true
	}
	keys := dayFileKeys(from, end)
	// 默认 32 天约 13 MiB。预算按整个计费周期计算，从最近一天读起，
	// 保留较忙的单日；超限只承认完整行，并返回可重试的部分状态。
	budget := policyHistoryBudget
	for i := len(keys) - 1; i >= 0; i-- {
		dk := keys[i]
		if ctx.Err() != nil {
			h.note("cancelled", today[dk])
			break
		}
		path, err := statsHistoryPath(dir, dk)
		if os.IsNotExist(err) {
			if _, capture := q.capture[dk]; capture {
				q.capture[dk] = historyPrefix{Hash: fmt.Sprintf("%x", sha256.Sum256(nil))}
			}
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
		f, size, err := output.OpenHistorySnapshot(path)
		if err != nil {
			h.note("read_failed", today[dk])
			continue
		}
		handoffs := q.indexHandoffs(dk, q.checkPrefixes(f, dk, size, budget))
		reason := walkHistorySnapshot(f, size, &budget, 1<<20, func(row histRow, offset int64) bool {
			if ctx.Err() != nil {
				return false
			}
			if row.Ts <= 0 || row.missingCounters {
				h.note("invalid_row", today[dk])
				return true
			}
			if row.Ts < from.Unix() || row.Ts >= to.Unix() {
				return true
			}
			inDay := row.Ts >= day.Unix()
			if row.TimeUncertain {
				h.note("writer_failed", inDay)
				return true
			}
			mac := strings.ToLower(row.MAC)
			if !macRE.MatchString(mac) {
				h.note("invalid_row", inDay)
				return true
			}
			if limitSkipMAC(mac) {
				return true
			}
			mac = resolveMACAlias(q.legacy, mac)
			batch := &h
			if record, ok := handoffs[mac]; ok {
				i, certain := record.historyPart(offset, row.Ts)
				if !certain {
					h.note("handoff_unverified", inDay)
					return true
				}
				if i < len(record.parts) {
					batch = h.period(i)
				}
				// 同一秒的实测零可核对时区变更后旧段是否仍在窗口内。
				// 不覆盖此前的非零增量，也不转移重连会话的任何字节。
				if i > 0 && record.parts[i-1].Until == row.Ts && row.RX == 0 && row.TX == 0 {
					prior := h.period(i - 1)
					if _, seen := prior.month[mac]; !seen {
						prior.month[mac] = rxTxPair{}
					}
					if _, seen := prior.day[mac]; inDay && !seen {
						prior.day[mac] = 0
					}
				}
			}
			if limitSkipMAC(mac) {
				return true
			}
			p, ok := batch.month[mac]
			if !ok && len(batch.month) >= 32768 {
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
			if row.RX != 0 || row.TX != 0 {
				if batch.first[mac] == 0 || row.Ts < batch.first[mac] {
					batch.first[mac] = row.Ts
				}
				batch.last[mac] = max(batch.last[mac], row.Ts)
			}
			if inDay {
				batch.day[mac] += row.RX + row.TX
			}
			batch.month[mac] = rxTxPair{p.RX + row.RX, p.TX + row.TX}
			return true
		})
		f.Close()
		h.note(reason, today[dk])
	}
	return h
}

func sumStatsHistory(dir string, from, to time.Time) map[string]uint64 {
	h := readPolicyHistory(context.Background(), dir, from, from, to, loadMACAliases(dir))
	return h.day
}

func (u *usageAcc) hasAliasHistory() bool {
	return u.HistSources != "" && (u.HistDay > 0 || u.HistMonthRx > 0 || u.HistMonthTx > 0 || u.HistEarlier != nil)
}

// 配额下限按设备的实际来源集合保存。合法空表表示主动解绑，不能与
// 有绑定记录时突然丢失的文件混淆。调用者持有控制器锁。
func (c *limitCtl) needsAliasTableLocked() bool {
	for _, record := range c.st.Handoffs {
		if record.To != "" {
			return true
		}
		for i := range record.Parts {
			if record.Parts[i].Usage.hasAliasHistory() {
				return true
			}
		}
	}
	if len(c.histAliases) != 0 {
		return true
	}
	for _, s := range c.st.Devices {
		if s.Usage.hasAliasHistory() {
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

// 只增加别名时，原有用量仍是新组的下限。移除或替换任一旧来源后须重新核实。
func (u *usageAcc) historySourcesWithin(tag string) bool {
	if u.HistSources == "" || u.HistSources == tag {
		return true
	}
	if len(u.HistSources) >= len(tag) {
		return false
	}
	current := strings.Split(tag, ",")
	for old := range strings.SplitSeq(u.HistSources, ",") {
		if i := sort.SearchStrings(current, old); i == len(current) || current[i] != old {
			return false
		}
	}
	return true
}

// 告警去重记录不参与执行决策。只有已经按配额目标下发、读回匹配的规则
// 才能在同一策略、同一周期暂时缺证时继续保持。日月可同时超额。
type quotaReceipt struct {
	Policy quotaPolicy `json:"policy"`
	Rule   limitRule   `json:"rule"`
	Reason string      `json:"reason"`
	Day    string      `json:"day,omitempty"`
	Month  string      `json:"month,omitempty"`
}

func (s *ctlDevState) updateQuotaReceipt(q *quotaPolicy, eff effectiveResult, p *policyPeriod, d *quotaDecision, o limitObservation) bool {
	var next quotaReceipt
	prior := s.Receipt
	applied := appliedStatus(s.LastApplyStatus) || s.LastApplyStatus == "" && prior.Reason == "quota" && prior.Rule == eff.Rule
	if q != nil && eff.Reason == "quota" && applied && s.Adopted && s.Applying == nil && !o.Pending && o.TargetUpKbit == 0 &&
		s.LastObserved == eff.Rule && s.LastDesired == eff.Rule && eff.Rule != s.Base {
		// 两个周期独立核对，避免一项实测超额时丢弃另一项仍待核实的同策略凭据。
		next = quotaReceipt{Policy: *q, Rule: eff.Rule, Reason: eff.Reason}
		if d.overDay || d.keepDay {
			next.Day = p.dayKey
		}
		if d.overMonth || d.keepMonth {
			next.Month = p.monthKey
		}
	}
	s.Receipt = next
	return prior != next
}

func (s *ctlDevState) keepConfirmedQuota(p *policyPeriod, pol *devicePolicy, dayMissing, monthMissing bool) (bool, bool) {
	prior, q := s.Receipt, pol.Quota
	if !s.Adopted || s.Applying != nil || prior.Reason != "quota" || prior.Policy != *q || s.LastDesired != s.LastObserved || prior.Rule != s.LastObserved || s.LastObserved == s.Base {
		return false, false
	}
	daily := dayMissing && q.DailyGB > 0 && prior.Day == p.dayKey
	monthly := monthMissing && q.MonthlyGB > 0 && prior.Month == p.monthKey
	if !daily && !monthly {
		return false, false
	}
	previous := effectiveRule(s.Base, quotaVerdictOf(q, true), pol.Schedule, p.now)
	if previous.Reason != "quota" || previous.Rule != prior.Rule {
		return false, false
	}
	return daily, monthly
}
