package main

import (
	"context"
	"maps"
	"time"

	"hnc.io/dpid/tzlocal"
)

// refreshHistoryLocked 保留同一计费周期内已观测的 DPI 合计下限。
// 与防火墙差分单独保存，防止重复累加。日志轮转、短时不可读和重启均不应
// 使已用配额回退。撤销设备合并时必须重新按归属计算，不能沿用原合计。
// 调用方持有 mu。
func (c *limitCtl) refreshHistoryLocked(p *policyPeriod, want bool) {
	now, ds, ms := p.now, p.day, p.month
	var aliases map[string]string
	aliasFailed := false
	if want {
		current, present, err := cachedMACAliases(c.hncDir)
		aliasFailed = err != nil || !present && c.needsAliasTableLocked()
		if aliasFailed {
			aliases = c.histAliases
		} else {
			aliases = current
		}
	}
	every := limitHistEvery
	// 窗口变短后可能长期没有新流量，不因此加速全月扫描。
	if c.histIssue != "" && c.histIssue != unverifiedPeriod {
		every = time.Minute
	}
	refresh := c.histDayStart != ds.Unix() || c.histMonStart != ms.Unix() ||
		now.Sub(c.histAt) >= every || now.Before(c.histAt)
	if !refresh && (!want || c.histMonKey == p.monthKey && maps.Equal(aliases, c.histAliases) && aliasFailed == (c.histIssue == "aliases_unavailable")) {
		return
	}
	c.histDayStart, c.histMonStart = ds.Unix(), ms.Unix()
	c.histAt, c.histAliases = now, aliases
	c.histRevision++
	if !want {
		c.histCredits = nil
		c.histDay, c.histMon, c.histMonSplit, c.histOldest, c.histMonKey = nil, nil, nil, 0, ""
		c.histIssue, c.histDayIssue = "", false
		return
	}
	ownership := c.st.ownership(aliases, aliasFailed)
	var history policyHistory
	if aliasFailed {
		history = newPolicyHistory()
		history.note("aliases_unavailable", true)
	} else {
		history = readOwnedHistory(context.Background(), c.hncDir, ms, ds, now.Add(time.Second), ownership)
	}
	c.histDay, c.histMonSplit, c.histOldest = history.day, history.month, history.oldest
	c.histIssue, c.histDayIssue = history.issue, history.dayIssue
	c.histMonKey = p.monthKey
	c.histCredits = ownership.credits(history, ds, newUsageMonthKey(ms, c.st.BillingDay), c)
	// 旧地址只产生 DPI 增量、没有可用防火墙读数时也要保存已确认下限。
	for mac := range ownership.handoffs {
		if d := history.month[mac]; d.RX != 0 || d.TX != 0 {
			c.devState(mac)
		}
	}
	tags := ownership.sources
	if tags == nil && !aliasFailed {
		tags = historySources(ownership.legacy)
	}
	for mac := range c.policies {
		if !limitSkipMAC(mac) {
			c.devState(mac)
		}
	}
	for mac, s := range c.st.Devices {
		if limitSkipMAC(mac) {
			continue
		}
		u := &s.Usage
		prev := *u
		u.rollover(p.dayKey, p.monthKey, ds, c.histMonStart)
		if !aliasFailed && resolveMACAlias(ownership.legacy, mac) != mac {
			u.resetHistorySources("")
		}
		u.mergePeriodHistory(history, mac, tags, ds, c.histMonStart)
		_, hasMonth := history.month[mac]
		if (u.monthFloorOutside(c.histMonStart) || u.monthCounterUnverified(c.histMonStart) && !hasMonth) && c.histIssue == "" {
			c.histIssue = unverifiedPeriod
		}
		if prev != *u {
			c.usageDirty = true
		}
	}
	c.histMon = make(map[string]uint64, len(c.histMonSplit))
	for mac, v := range c.histMonSplit {
		c.histMon[mac] = v.RX + v.TX
	}
}

func (u *usageAcc) resetHistorySources(tag string) {
	u.HistDay, u.HistMonthRx, u.HistMonthTx = 0, 0, 0
	u.HistDayStart, u.HistMonthStart = 0, 0
	u.HistMonthLast, u.HistEarlier = 0, nil
	u.HistSources = tag
}

// 旧状态只保留日期标签，无法追溯当时的时区。首次见到同名日期时保留
// 已确认的下限，并从本次起使用本地账期的真实起点核实来源。
func (u *usageAcc) bindHistoryStarts(day, month int64) {
	if u.HistDay != 0 && u.HistDayStart == 0 {
		u.HistDayStart = day
	}
	if (u.HistMonthRx != 0 || u.HistMonthTx != 0) && u.HistMonthStart == 0 {
		u.HistMonthStart, u.HistMonthLast = month, 0
	}
}

const unverifiedPeriod = "period_unverified"

// 起点提前时，新窗口包含旧窗口。已核实的旧量仍是可信下限；
// 只有起点推后才可能带入本期以外的记录。调用前已核对日期标签。
func (u *usageAcc) dayFloorOutside(day int64) bool {
	return u.HistDayStart != 0 && u.HistDayStart < day && u.HistDay != 0
}

func (u *usageAcc) monthFloorOutside(month int64) bool {
	return u.HistMonthStart != 0 && u.HistMonthStart < month && (u.HistMonthRx != 0 || u.HistMonthTx != 0)
}

func (c *limitCtl) historyMonthCurrent(key string, start time.Time) bool {
	return c.histMonKey == key && c.histMonStart == start.Unix()
}

// 跨时区后日期标签可能相同，实际覆盖时段却不同。已读到新时段完整记录
// （包括实测零）时按新记录重建。缺失或损坏时保留旧凭据供重试和确认
// 既有限制，不把旧量写进本期的月账、配额判定或告警。
func (u *usageAcc) mergePeriodHistory(h policyHistory, mac string, sources map[string]string, ds time.Time, month int64) {
	// 别名表不可读时保留原凭据。新增别名只有实际计入后才属于下限的来源。
	tag := sources[mac]
	if sources != nil && !u.historySourcesWithin(tag) {
		u.resetHistorySources(tag)
	}
	day := ds.Unix()
	total, hasDay := h.day[mac]
	if u.dayFloorOutside(day) {
		if hasDay && !h.dayIssue {
			u.HistDay, u.HistDayStart, u.HistSources = total, day, tag
		}
	} else if total > u.HistDay {
		u.HistDay, u.HistDayStart, u.HistSources = total, day, tag
	} else if total < u.HistDay {
		h.day[mac] = u.HistDay
	}
	split, hasMonth := h.month[mac]
	// 原文件轮转后，若所有非零记录都处于缩短后的账期内，仍能迁移这份下限。
	first := max(month, h.first[mac])
	outside := u.monthFloorOutside(month)
	floor := u.historyAt(month, 0)
	if hasMonth && (!outside || h.issue == "") {
		next := *u
		if outside {
			next.closeHistory(month)
		}
		next.HistMonthRx, next.HistMonthTx, next.HistMonthStart, next.HistMonthLast = split.RX, split.TX, first, h.last[mac]
		candidate := next.historyAt(month, 0)
		if outside || candidate.RX+candidate.TX > floor.RX+floor.TX {
			next.HistSources = tag
			*u, floor = next, candidate
		}
	}
	if split.RX+split.TX < floor.RX+floor.TX {
		h.month[mac] = floor
	}
	u.bindHistoryStarts(day, month)
	// 本地日首提前时，原先属于两天的历史也可能完整落在同一日。
	if u.HistEarlier != nil || u.HistMonthStart >= day && u.HistMonthLast > 0 {
		sameDay := u.historyAt(day, tzlocal.DayStart(ds, 1).Unix())
		if sameDay.RX+sameDay.TX > h.day[mac] {
			h.day[mac] = sameDay.RX + sameDay.TX
		}
	}
}

// 防火墙只有累计数，切换时区后不能按比例拆分。First 是第一笔增量
// 最早可能发生的时刻。窗口缩短且包含范围不明时，保留原总量和方向；
// 从新窗口内的首个可信基线起，另记该基线之前的累计，供读取时扣除。
// 仅保存最近一次分界。再次缩短时宁可只计可确认的后续增量。
// 日账只有总量，用 BeforeRX 保存。旧状态无起点时沿用原有兼容口径。
type counterWindow struct {
	First    int64  `json:"first,omitempty"`
	Since    int64  `json:"since,omitempty"`
	BeforeRX uint64 `json:"before_rx,omitempty"`
	BeforeTX uint64 `json:"before_tx,omitempty"`
}

func (w *counterWindow) record(start, prev int64, empty bool, rx, tx uint64) {
	// 自然跨日时 rollover 已绑定新日首，即使零点后反复读到旧快照，
	// 首笔实际增量仍按原口径记入新日。换区而日期标签相同时保留旧起点。
	if empty && prev > 0 {
		w.First = max(w.First, prev)
	}
	if w.First == 0 {
		w.First = start
	}
	if w.First < start && w.Since < start && prev >= start {
		w.Since, w.BeforeRX, w.BeforeTX = prev, rx, tx
	}
}

func (u *usageAcc) dayCounterOutside(start int64) bool {
	return u.DayBytes != 0 && u.DayWindow.First != 0 && u.DayWindow.First < start
}

func (u *usageAcc) monthCounterOutside(start int64) bool {
	return u.MonthBytes != 0 && u.MonthWindow.First != 0 && u.MonthWindow.First < start
}

func (u *usageAcc) dayAt(start int64) uint64 {
	w := u.DayWindow
	if !u.dayCounterOutside(start) {
		return u.DayBytes
	}
	if w.Since < start || w.BeforeRX > u.DayBytes {
		return 0
	}
	return u.DayBytes - w.BeforeRX
}

// 给配额、全局告警和月账（含重启后的首次冷读）提供相同的本期防火墙量。
func (u *usageAcc) monthAt(start int64) (uint64, rxTxPair, bool) {
	total, p, measured := u.currentMonthAt(start)
	closed, ok := sumEvidence(start, 0, u.ClosedMonth)
	if ok && closed != (rxTxPair{}) && closed.RX+closed.TX <= ^uint64(0)-total && closed.RX <= ^uint64(0)-p.RX && closed.TX <= ^uint64(0)-p.TX {
		total += closed.RX + closed.TX
		p.RX += closed.RX
		p.TX += closed.TX
		measured = true
	}
	return total, p, measured
}

func (u *usageAcc) currentMonthAt(start int64) (uint64, rxTxPair, bool) {
	w := u.MonthWindow
	if !u.monthCounterOutside(start) {
		return u.MonthBytes, rxTxPair{u.MonthRx, u.MonthTx}, u.MonthMeasured
	}
	// 一组为原计数窗口已知分界后的量，另一组来自按日保存的可验证增量。
	// 二者可能完全重叠，取较大一份，不重复累加。
	p, _ := u.monthSegmentsBetween(start, 0)
	measured := p != (rxTxPair{})
	if w.Since >= start && w.BeforeRX <= u.MonthRx && w.BeforeTX <= u.MonthTx {
		after := rxTxPair{u.MonthRx - w.BeforeRX, u.MonthTx - w.BeforeTX}
		if after.RX <= u.MonthBytes && after.TX <= u.MonthBytes-after.RX && after.RX+after.TX >= p.RX+p.TX {
			p, measured = after, true
		}
	}
	return p.RX + p.TX, p, measured
}

// 地址合并时仍只保留一个分界。起点较早的一份可能落在缩短后的
// 账期之外，起点较晚的另一份仍能独立计入。入参是实际转入的量。
func (w counterWindow) merged(src counterWindow, own, added rxTxPair) counterWindow {
	if added == (rxTxPair{}) {
		return w
	}
	if own == (rxTxPair{}) {
		return src
	}
	first := min(w.First, src.First)
	if first == 0 {
		first = max(w.First, src.First)
	}
	out := counterWindow{First: first}
	cut := max(w.First, src.First, w.Since, src.Since)
	if cut <= first {
		return out
	}
	out.Since = cut
	before := func(part counterWindow, n rxTxPair) {
		if part.First >= cut {
			return
		}
		if part.Since >= cut {
			n.RX = min(n.RX, part.BeforeRX)
			n.TX = min(n.TX, part.BeforeTX)
		}
		out.BeforeRX += n.RX
		out.BeforeTX += n.TX
	}
	before(w, own)
	before(src, added)
	return out
}

// 归档记录原目标的计数与采样时刻。撤销合并只恢复原有时间范围，
// 后续新增仍留在当前总数里。若旧目标从未采过样，合并时刻是保守下界。
func (w counterWindow) restored(base int64, before, current rxTxPair) counterWindow {
	if current == before || base <= 0 || w.Since != 0 {
		return w
	}
	if before == (rxTxPair{}) {
		return counterWindow{First: base}
	}
	if w.First != 0 && base > w.First {
		w.Since, w.BeforeRX, w.BeforeTX = base, before.RX, before.TX
	}
	return w
}
