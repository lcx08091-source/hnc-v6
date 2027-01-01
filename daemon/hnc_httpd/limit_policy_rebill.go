package main

import (
	"slices"
	"time"

	"hnc.io/dpid/tzlocal"
)

// 防火墙按基线所属的自然日分段。First 是首笔最早时间，Last 是末笔实测时间。
// 缩短计费月时不按时长摊分。
type counterSegment struct {
	First int64  `json:"first"`
	RX    uint64 `json:"rx"`
	TX    uint64 `json:"tx"`
	Last  int64  `json:"last,omitempty"`
}

type monthEvidence struct {
	Segments []counterSegment `json:"segments"`
}

const maxMonthSegments = 32

func (u *usageAcc) recordMonthSegment(day, prev, observed int64, loc *time.Location, rx, tx uint64) {
	if day <= 0 || prev <= 0 {
		return
	}
	first := max(prev, u.MonthWindow.First)
	if observed < first {
		u.CounterSince = 0
		return
	}
	if u.Evidence == nil {
		u.Evidence = &monthEvidence{}
	}
	rows := u.Evidence.Segments
	if len(rows) > 0 {
		last := &rows[len(rows)-1]
		// 跨日按实际基线所属日期分段。上一笔非零增量可能早于基线好几天。
		if first < day {
			day = dayStart(time.Unix(first, 0).In(loc)).Unix()
		}
		if last.First >= day {
			last.First = min(last.First, first)
			last.Last = max(last.Last, observed)
			last.RX += rx
			last.TX += tx
			return
		}
	}
	if len(rows) >= maxMonthSegments {
		u.CounterSince = max(u.CounterSince, rows[0].Last+1)
		rows = rows[1:]
	}
	u.Evidence.Segments = append(rows, counterSegment{First: first, RX: rx, TX: tx, Last: observed})
}

// 只合计整个落在窗口内的实测分段。end 为零表示不限定结束时刻。
// 旧状态没有末笔时刻，仍可用起点判定月下限，但不能证明跨界完整。
func sumEvidence(start, end int64, groups ...*monthEvidence) (rxTxPair, bool) {
	var pair rxTxPair
	for _, evidence := range groups {
		if evidence == nil {
			continue
		}
		if len(evidence.Segments) > maxMonthSegments {
			return rxTxPair{}, false
		}
		for _, row := range evidence.Segments {
			if row.First <= 0 || row.Last != 0 && row.Last < row.First {
				return rxTxPair{}, false
			}
			if row.First < start || end > 0 && max(row.First, row.Last) >= end {
				continue
			}
			left := ^uint64(0) - pair.RX - pair.TX
			if row.RX > left || row.TX > left-row.RX {
				return rxTxPair{}, false
			}
			pair.RX += row.RX
			pair.TX += row.TX
		}
	}
	return pair, true
}

func (u *usageAcc) monthSegmentsBetween(start, end int64) (rxTxPair, bool) {
	p, ok := sumEvidence(start, end, u.Evidence, u.ImportedMonth)
	if !ok || p.RX > u.MonthRx || p.TX > u.MonthTx || p.RX+p.TX > u.MonthBytes {
		return rxTxPair{}, false
	}
	return p, true
}

// 旧样本跨越新起点时只能核实下限。连续采样、有该时刻的基线且所有
// 分段均能明确归属时，改结算日不应永久留下缺口标记。
func (u *usageAcc) counterCovers(start int64) bool {
	prev := u.PrevSampleNS / int64(time.Second)
	if !u.HavePrev || u.ImportedMonth != nil || u.CounterSince <= 0 || u.CounterSince > start || prev < start {
		return false
	}
	exact := prev == start
	for _, e := range []*monthEvidence{u.Evidence, u.ClosedMonth} {
		if e == nil {
			continue
		}
		for _, row := range e.Segments {
			if row.Last == 0 || row.First < start && row.Last >= start {
				return false
			}
			exact = exact || row.First == start
		}
	}
	return exact
}

func (u *usageAcc) monthCounterUnverified(start int64) bool {
	return u.monthCounterOutside(start) && !u.counterCovers(start)
}

func newUsageMonthKey(start time.Time, billingDay int) usageMonthKey {
	return usageMonthKey{label: start.Format(time.DateOnly), start: start.Unix(), billingDay: billingDay, loc: start.Location()}
}

// 换区可能同时改变日、月标签。当前窗口即使只覆盖原月中的某个分段，
// 也要保留原账，再由 monthAt 挑选窗口内的实测下限。校时回拨时排除未来的分段。
func (u *usageAcc) overlapsMonth(key usageMonthKey) bool {
	inside := func(at int64) bool {
		return at >= key.start && billingPeriodStart(time.Unix(at, 0).In(key.loc), key.billingDay).Unix() == key.start
	}
	if (u.HistMonthRx > 0 || u.HistMonthTx > 0) && inside(u.HistMonthStart) {
		return true
	}
	if u.MonthBytes == 0 {
		// 新期尚无实测流量就又换区时，只有已结分段可能落入恢复的窗口。
		if u.HistMonthRx == 0 && u.HistMonthTx == 0 {
			for _, group := range []*monthEvidence{u.ClosedMonth, u.HistEarlier} {
				if group == nil {
					continue
				}
				for _, row := range group.Segments {
					if inside(row.First) && inside(max(row.First, row.Last)) {
						return true
					}
				}
			}
		}
		return false
	}
	if inside(u.MonthWindow.First) || inside(u.MonthWindow.Since) {
		return true
	}
	for _, evidence := range []*monthEvidence{u.Evidence, u.ImportedMonth} {
		if evidence == nil {
			continue
		}
		for _, row := range evidence.Segments {
			if inside(row.First) {
				return true
			}
		}
	}
	return false
}

// 改结算日时把旧计数保留为带时间范围的凭据。月账冷读只对副本执行此操作，
// 计费循环才写回状态。自然换月仍交给 rollover 清空，防止续用旧月。
func (u *usageAcc) repriceMonth(key usageMonthKey, previousDay int) {
	if key.billingDay == 0 || u.MonthKey == "" || u.MonthKey == key.label {
		return
	}
	inside := u.overlapsMonth(key)
	if !inside && previousDay == key.billingDay {
		return
	}
	if !inside && u.DayKey < key.label {
		// 新日第一轮采样前就改了结算日，旧量可能全部早于新起点。
		// 旧账在原规则下仍未到期时保留凭据，供再次扩大窗口时核实。
		start := time.Unix(key.start, 0).In(key.loc)
		if previousDay == 0 || billingPeriodStart(start, previousDay).Format(time.DateOnly) != u.MonthKey {
			return
		}
	}
	if !inside && previousDay == 0 {
		// 旧状态没有保存设置值，以最后结算日期和原月键核对是否为自然跨期。
		prior, err := time.Parse(time.DateOnly, u.DayKey)
		if err != nil || billingPeriodStart(prior, key.billingDay).Format(time.DateOnly) == u.MonthKey {
			return
		}
	}
	old, ok := policyDateStart(u.MonthKey, key.loc)
	if !ok {
		return
	}
	if u.MonthWindow.First == 0 && u.MonthBytes != 0 {
		u.MonthWindow.First = old.Unix()
	}
	u.bindHistoryStarts(0, old.Unix())
	u.MonthKey = key.label
	if u.MonthGap == "" || u.MonthGap == unverifiedPeriod {
		if u.counterCovers(key.start) && !u.monthFloorOutside(key.start) {
			u.MonthGap = ""
		} else if key.start < old.Unix() || u.monthCounterOutside(key.start) || u.monthFloorOutside(key.start) {
			u.MonthGap = unverifiedPeriod
		}
	}
}

// 已经自然结转的防火墙增量仍可能落入改结算日后的窗口。只保存最近
// 一个月内本设备有时间凭据的增量。移入量随来源账本核对，避免重复。
func (u *usageAcc) closeCounter(month, earliest int64) {
	if u.ClosedMonth == nil && u.Evidence == nil {
		return
	}
	var rows []counterSegment
	for _, group := range []*monthEvidence{u.ClosedMonth, u.Evidence} {
		if group == nil {
			continue
		}
		for _, row := range group.Segments {
			if row.First >= earliest && max(row.First, row.Last) < month {
				rows = append(rows, row)
			}
		}
	}
	u.ClosedMonth = nil
	if n := len(rows); n > 0 {
		u.ClosedMonth = &monthEvidence{Segments: rows[max(0, n-maxMonthSegments):]}
	}
}

// DPI 快照带上下行合计，只有两端时间可核对、互不重叠的快照才可拼接。
func (u *usageAcc) closeHistory(start int64) {
	if u.HistMonthStart <= 0 || u.HistMonthLast < u.HistMonthStart || u.HistMonthLast >= start || u.HistMonthRx == 0 && u.HistMonthTx == 0 {
		return
	}
	var rows []counterSegment
	if u.HistEarlier != nil {
		rows = u.HistEarlier.Segments
		if n := len(rows); n > 0 && rows[n-1].Last >= u.HistMonthStart {
			// 再次读到覆盖旧记录的原文件，不能与旧快照叠加。
			return
		}
	}
	row := counterSegment{First: u.HistMonthStart, Last: u.HistMonthLast, RX: u.HistMonthRx, TX: u.HistMonthTx}
	rows = slices.Clone(rows[max(0, len(rows)-maxMonthSegments+1):])
	u.HistEarlier = &monthEvidence{Segments: append(rows, row)}
}

// 冷读、策略与告警复用同一历史下限。原文件重现时与此前快照可能重叠，
// 只补入早于当前快照起点、来源相同的完整历史。
func (u *usageAcc) historyAt(start, end int64) rxTxPair {
	var p rxTxPair
	before := end
	if !u.monthFloorOutside(start) && (end == 0 || u.HistMonthStart >= start && u.HistMonthLast >= u.HistMonthStart && u.HistMonthLast < end) {
		p = rxTxPair{u.HistMonthRx, u.HistMonthTx}
		if p != (rxTxPair{}) {
			before = u.HistMonthStart
			if before == 0 {
				return p
			}
		}
	}
	earlier, ok := sumEvidence(start, before, u.HistEarlier)
	if ok && earlier.RX+earlier.TX <= ^uint64(0)-p.RX-p.TX {
		p.RX += earlier.RX
		p.TX += earlier.TX
	}
	return p
}

func (u *usageAcc) closeMonth(ds time.Time, month int64) {
	earliest := tzlocal.DayStart(ds, -maxMonthSegments).Unix()
	u.closeCounter(month, earliest)
	u.closeHistory(month)
	if e := u.HistEarlier; e != nil {
		i := 0
		for i < len(e.Segments) && e.Segments[i].First < earliest {
			i++
		}
		// 校时跨回旧月时，未来的历史下限不能随本期账目重新启用。
		j := len(e.Segments)
		for j > i && e.Segments[j-1].Last >= month {
			j--
		}
		if i == j {
			u.HistEarlier = nil
		} else if i > 0 || j < len(e.Segments) {
			u.HistEarlier = &monthEvidence{Segments: e.Segments[i:j]}
		}
	}
}

func (u *usageAcc) validEvidence() bool {
	if _, ok := u.monthSegmentsBetween(0, 0); !ok {
		return false
	}
	if _, ok := sumEvidence(0, 0, u.ClosedMonth); !ok {
		return false
	}
	if u.PrevDayEnd < 0 || u.CounterSince < 0 || u.HistMonthLast != 0 && u.HistMonthLast < u.HistMonthStart {
		return false
	}
	if u.HistEarlier == nil {
		return true
	}
	if _, ok := sumEvidence(0, 0, u.HistEarlier); !ok {
		return false
	}
	var last int64
	for _, row := range u.HistEarlier.Segments {
		if row.First <= last || row.Last < row.First {
			return false
		}
		last = row.Last
	}
	return true
}
