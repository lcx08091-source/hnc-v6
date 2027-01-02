package main

import (
	"slices"
	"time"

	"hnc.io/dpid/tzlocal"
)

// 归档和实时账本可能在轮询的两侧。先按同一个实际窗口核对计数再相加。
func (u *usageAcc) advanceMergePeriod(ds, ms time.Time, billingDay int) {
	key := newUsageMonthKey(ms, billingDay)
	u.repriceMonth(key, 0)
	u.rollover(ds.Format(time.DateOnly), key.label, ds, key.start)
}

// 轮询间隙合并时，归档和转入必须用同一笔末次读数。未知归属不能猜测。
// 输入已过 readDevices 的时间、计数族、模拟记录和归属校验。
func (a *macMergeArchive) settleSourceCounter(rows map[string]devObs, now time.Time, billingDay int) {
	o := rows[a.FromMAC]
	ds, ms := dayStart(now), billingPeriodStart(now, billingDay)
	src := a.FromSnap.CtlState
	if !o.hasCnt || o.observed < 0 {
		// 移交也可能先于看见缺测的那次轮询。
		if !o.online || o.binding == "" {
			return
		}
		if src == nil {
			src = &ctlDevState{LastSeen: now.Unix()}
			a.FromSnap.CtlState = src
		} else {
			before := src.Usage
			a.priorUsage = &before
		}
		src.Usage.advanceMergePeriod(ds, ms, billingDay)
		src.Usage.waitForCounter(o)
		return
	}
	if o.observed < ds.Unix() || o.observed > now.Unix()+5 {
		return
	}
	if src != nil && src.Usage.HavePrev && o.fileStamp < src.Usage.PrevSampleNS {
		return
	}
	// 移交前的累计属于目标。只有带归属代次的实测，才可作为来源下一次差分的起点。
	if o.binding != "" {
		a.sourceBaseline = &ctlDevState{LastSeen: o.observed}
		a.sourceBaseline.Usage.addObserved(o, ds.Format(time.DateOnly), ms.Format(time.DateOnly), ds, ms.Unix(), now.Unix())
	}
	if src == nil || !src.Usage.HavePrev {
		return
	}
	u := &src.Usage
	if !u.sameCounter(o) {
		return
	}
	if o.binding == "" {
		if o.ip == "" || o.ip != u.PrevIP {
			return
		}
		for mac, d := range rows {
			if mac != a.FromMAC && d.ip == o.ip {
				return
			}
		}
	}
	before := *u
	if u.DayKey != ds.Format(time.DateOnly) || u.MonthKey != ms.Format(time.DateOnly) {
		if o.binding == "" {
			return
		}
		u.advanceMergePeriod(ds, ms, billingDay)
		if dst := a.ToBefore.CtlState; dst != nil {
			prior := dst.Usage
			a.priorTargetUsage = &prior
			dst.Usage.advanceMergePeriod(ds, ms, billingDay)
		}
	}
	a.priorUsage = &before
	u.observeMergeCounter(o, ds, ms, now)
	if a.sourceBaseline != nil {
		// 同一代次的存量已经在移交前结算，不能当作无起点的首次读数。
		// 日、月原本未能核实的缺口仍然保留。
		base := &a.sourceBaseline.Usage
		base.DayGap, base.MonthGap = u.DayGap, u.MonthGap
	}
}

// addObserved 可能原地追加当天分段，失败的预演不能动原账。
func (u *usageAcc) observeMergeCounter(o devObs, ds, ms, now time.Time) {
	if u.Evidence != nil {
		u.Evidence = &monthEvidence{Segments: slices.Clone(u.Evidence.Segments)}
	}
	u.addObserved(o, ds.Format(time.DateOnly), ms.Format(time.DateOnly), ds, ms.Unix(), now.Unix())
}

// 日合计和月合计分别选取，不把一份流量的两个计数来源相加。
// split 对应同一份月账，旧版缺拆分时仍由原有出口标明。
type quotaAmount struct {
	day, month uint64
	split      rxTxPair
}

func addQuotaAmount(a, b uint64) uint64 { return a + min(b, ^uint64(0)-a) }

func (a quotaAmount) plus(b quotaAmount) quotaAmount {
	return quotaAmount{addQuotaAmount(a.day, b.day), addQuotaAmount(a.month, b.month), rxTxPair{addQuotaAmount(a.split.RX, b.split.RX), addQuotaAmount(a.split.TX, b.split.TX)}}
}

func (a quotaAmount) minus(b quotaAmount) quotaAmount {
	return quotaAmount{satSub(a.day, b.day), satSub(a.month, b.month), rxTxPair{satSub(a.split.RX, b.split.RX), satSub(a.split.TX, b.split.TX)}}
}

func (a quotaAmount) hasSplit() bool {
	return a.split.RX <= a.month && a.split.TX == a.month-a.split.RX
}

func (a quotaAmount) best(h quotaAmount) quotaAmount {
	a.day = max(a.day, h.day)
	if h.month > a.month || h.month == a.month && h.month > 0 && !a.hasSplit() {
		a.month, a.split = h.month, h.split
	}
	return a
}

func historyAmount(day uint64, m rxTxPair) quotaAmount {
	return quotaAmount{day, addQuotaAmount(m.RX, m.TX), m}
}

// 旧账的计数已在目标防火墙累计中，先扣除转入部分再按各自来源选取可信下限。
type quotaCredit struct {
	transferred, selected, continued quotaAmount
	dayMissing, monthMissing         bool
}

func (g quotaCredit) combined(own, history quotaAmount) quotaAmount {
	return own.minus(g.transferred).best(history.plus(g.continued)).plus(g.selected)
}

// 旧版只有合并后的别名，没有会话分界。若整组迁移，先按旧来源合并再择高，
// 不能把旧组里同一笔 DPI 同时算进新目标和旧组的已确认下限。
type quotaOwnership struct {
	legacy      map[string]string
	sources     map[string]string
	handoffs    map[string]usageHandoff
	owners      map[string]string
	capture     map[string]historyPrefix
	unconfirmed int64
}

func (st *ctlStateFile) ownership(aliases map[string]string, failed bool) quotaOwnership {
	if len(st.Handoffs) == 0 {
		return quotaOwnership{legacy: aliases}
	}
	owners, _ := handoffOwners(st.Handoffs)
	q := quotaOwnership{legacy: cloneAliasMap(aliases), handoffs: make(map[string]usageHandoff), owners: owners}
	for mac, record := range st.Handoffs {
		target := owners[mac]
		if !failed && resolveMACAlias(aliases, mac) != target {
			last := record.Parts[len(record.Parts)-1]
			if len(last.History) == 0 {
				continue
			}
			// 已落盘的累计与分段必须成套使用。旧别名尚未更新时若将原始
			// DPI 再并入另一端，会与已经移交或归还的防火墙累计重叠。
			q.unconfirmed = max(q.unconfirmed, last.Until)
		}
		q.handoffs[mac] = record
		delete(q.legacy, mac)
		for _, old := range record.Legacy {
			if failed || resolveMACAlias(aliases, old) == target {
				q.legacy[old] = mac
			}
		}
	}
	if !failed {
		q.sources = historySources(q.legacy)
	}
	return q
}

func (u *usageAcc) quotaAt(ds time.Time, month int64) quotaAmount {
	total, split, _ := u.monthAt(month)
	today := u.dayAt(ds.Unix())
	// 向西换区后，新日可能覆盖原来的两天。只取能核实在本日内的
	// 月分段，和日累计择大，不能把相同增量算两遍。
	if u.MonthBytes > today || u.ClosedMonth != nil {
		start, end := ds.Unix(), tzlocal.DayStart(ds, 1).Unix()
		if part, ok := u.monthSegmentsBetween(start, end); ok {
			closed, _ := sumEvidence(start, end, u.ClosedMonth)
			today = max(today, addQuotaAmount(part.RX+part.TX, closed.RX+closed.TX))
		}
	}
	return quotaAmount{today, total, split}
}

// A→B→C 的快照里，B 含 A，C 又含 B。先扣除直接移入的计数；
// 同一地址有多次合并时再扣上一分界的累计。每段与自己的历史去重后仅计给最终设备一次。
func (q quotaOwnership) credits(h policyHistory, ds time.Time, key usageMonthKey, update *limitCtl) map[string]quotaCredit {
	if len(q.handoffs) == 0 {
		return nil
	}
	day := ds.Format(time.DateOnly)
	amount := func(part usagePeriod) quotaAmount {
		u := part.Usage
		u.repriceMonth(key, 0)
		u.rollover(day, key.label, ds, key.start)
		// 自然换月后转入累计已清空，旧分段只留在来源。
		u.ClosedMonth = nil
		return u.quotaAt(ds, key.start)
	}
	transfers := make(map[string]quotaAmount)
	out := make(map[string]quotaCredit)
	for _, record := range q.handoffs {
		if record.To != "" {
			transfers[record.To] = transfers[record.To].plus(amount(record.Parts[len(record.Parts)-1]))
		}
	}
	for mac, record := range q.handoffs {
		target := q.owners[mac]
		g := out[target]
		changed := false
		var prev, carry quotaAmount
		for i, part := range record.Parts {
			b := h.period(i)
			b.issue, b.dayIssue = h.issue, h.dayIssue
			u := part.Usage
			u.repriceMonth(key, 0)
			u.rollover(day, key.label, ds, key.start)
			u.mergePeriodHistory(*b, mac, q.sources, ds, key.start)
			_, seenDay := b.day[mac]
			_, seenMonth := b.month[mac]
			g.dayMissing = g.dayMissing || u.dayFloorOutside(ds.Unix()) || u.dayCounterOutside(ds.Unix()) && !seenDay || u.DayGap != ""
			g.monthMissing = g.monthMissing || u.monthFloorOutside(key.start) || u.monthCounterUnverified(key.start) && !seenMonth || u.MonthGap != ""
			carry = carry.plus(historyAmount(b.day[mac], b.month[mac]))
			if !part.Continued {
				total := u.quotaAt(ds, key.start)
				own := total.minus(prev)
				if i == len(record.Parts)-1 && record.To != "" {
					own = own.minus(transfers[mac])
				}
				g.selected = g.selected.plus(own.best(carry))
				prev, carry = total, quotaAmount{}
			}
			if update != nil && part.Usage != u {
				if !changed {
					record.Parts = slices.Clone(record.Parts)
					changed = true
				}
				record.Parts[i].Usage = u
			}
		}
		if changed {
			update.st.Handoffs[mac] = record
			update.usageDirty = true
		}
		if record.To == "" {
			g.transferred, g.continued = prev, carry
		}
		out[target] = g
	}
	for target, g := range out {
		g.transferred = g.transferred.plus(transfers[target])
		out[target] = g
	}
	return out
}
