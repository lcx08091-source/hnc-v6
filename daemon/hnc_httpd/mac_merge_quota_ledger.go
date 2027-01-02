package main

import (
	"maps"
	"slices"
	"time"
)

// 分界前后同一 MAC 可能代表两次独立会话。防火墙用累计快照，DPI 用分段增量。
// 最后一段尚未归还时，To 保存直接接收者。其余段已经原路归还给当前设备。
// 账本在锁内替换，冷读可以在锁外使用旧快照，不能改写共享切片。
type usagePeriod struct {
	// 移交时没有实测分界，拆分后仍沿用同一计数代次。两段 DPI 下限合并后才可与计数择高。
	Continued bool                     `json:"continued,omitempty"`
	Until     int64                    `json:"until"`
	Usage     usageAcc                 `json:"usage"`
	History   map[string]historyPrefix `json:"history,omitempty"`
}
type usageHandoff struct {
	To     string        `json:"to,omitempty"`
	Legacy []string      `json:"legacy,omitempty"`
	Parts  []usagePeriod `json:"parts"`
}

// 定时结算可更新用量，但不能改变移交的顺序、目标和已提交的分界。
func (r usageHandoff) sameTransfer(stored usageHandoff) bool {
	n := len(r.Parts)
	if n == 0 || n != len(stored.Parts) || r.To != stored.To {
		return false
	}
	a, b := &r.Parts[n-1], &stored.Parts[n-1]
	return a.Until == b.Until && a.Continued == b.Continued && maps.Equal(a.History, b.History)
}

// 链式合并的直接接收者与已压平的别名不同。每条边至多走一次，同时检查环。
func handoffOwners(records map[string]usageHandoff) (map[string]string, bool) {
	owners := make(map[string]string, len(records))
	var visit func(string) string
	visit = func(mac string) string {
		if target, seen := owners[mac]; seen {
			return target
		}
		next := records[mac].To
		if next == "" {
			return mac
		}
		owners[mac] = ""
		target := visit(next)
		owners[mac] = target
		return target
	}
	for mac := range records {
		target := visit(mac)
		if target == "" {
			return nil, false
		}
		owners[mac] = target
	}
	return owners, true
}

func (st *ctlStateFile) validHandoffs() bool {
	if len(st.Handoffs) == 0 {
		return true
	}
	valid := func(mac string) bool { return validMAC(mac) && !limitSkipMAC(mac) }
	total := 0
	legacy := map[string]bool{}
	for mac, record := range st.Handoffs {
		total += len(record.Parts)
		if !valid(mac) || record.To != "" && !valid(record.To) || len(record.Parts) == 0 || total > 2*macAliasesMax {
			return false
		}
		for _, old := range record.Legacy {
			if !valid(old) || legacy[old] || old == mac || len(legacy) >= macAliasesMax {
				return false
			}
			legacy[old] = true
		}
		var prev int64
		for i := range record.Parts {
			part := &record.Parts[i]
			u := &part.Usage
			if part.Continued && i == len(record.Parts)-1 && record.To != "" {
				return false
			}
			if part.Until <= 0 || part.Until < prev && len(part.History) == 0 || !part.validPrefixes() || u.HistMonthRx > ^uint64(0)-u.HistMonthTx {
				return false
			}
			if !u.validEvidence() {
				return false
			}
			prev = part.Until
		}
	}
	_, ok := handoffOwners(st.Handoffs)
	return ok
}

// 对照刚核验的别名表清除已失效的移交，不能只看原始时间，后续合并会延长别名。
// 拆分后还要用分界对账，已经超出别名保留期的旧分段才可丢弃。
func (st *ctlStateFile) nextHandoffs(a *macMergeArchive, reverse bool, part usagePeriod) map[string]usageHandoff {
	records := maps.Clone(st.Handoffs)
	if records == nil {
		records = make(map[string]usageHandoff)
	}
	from, to := a.FromMAC, a.ToMAC
	if reverse {
		record, ok := records[from]
		if !ok || record.To != to {
			return records
		}
		record.To, record.Legacy = "", nil
		record.Parts = slices.Clone(record.Parts)
		last := &record.Parts[len(record.Parts)-1]
		last.Continued = part.Continued
		own := &last.Usage
		// 未完成的差分随基线归还给设备。留在已关闭的分段中将永远等不到恢复读数。
		if own.DayGap == pendingCounter {
			own.DayGap = ""
		}
		if own.MonthGap == pendingCounter {
			own.MonthGap = ""
		}
		// 子账将独立归还，不能永远留在本设备的已结分段中。
		for _, child := range records {
			if child.To != from {
				continue
			}
			u := child.Parts[len(child.Parts)-1].Usage
			if u.DayKey == own.DayKey {
				own.DayBytes = satSub(own.DayBytes, u.DayBytes)
			}
			if u.MonthKey == own.MonthKey {
				own.MonthBytes = satSub(own.MonthBytes, u.MonthBytes)
				own.MonthRx = satSub(own.MonthRx, u.MonthRx)
				own.MonthTx = satSub(own.MonthTx, u.MonthTx)
				own.ImportedMonth = nil
			}
		}
		records[from] = record
		return records
	}
	owners, _ := handoffOwners(records)
	inherited := make(map[string]bool)
	for mac, record := range records {
		if record.To != "" && a.activeAliases != nil && resolveMACAlias(a.activeAliases, mac) != owners[mac] {
			// 另一台设备的操作不能删除已结算、仍在等待别名发布的来源。
			last := &record.Parts[len(record.Parts)-1]
			if len(last.History) == 0 || a.MergedAt-last.Until > macAliasesTTL {
				delete(records, mac)
				continue
			}
		}
		for len(record.Parts) > 0 && a.MergedAt-record.Parts[0].Until > macAliasesTTL && (record.To == "" || len(record.Parts) > 1) {
			record.Parts = record.Parts[1:]
		}
		if len(record.Parts) == 0 {
			delete(records, mac)
		} else {
			records[mac] = record
			// 压平别名时，旧版来源仍归首次接收它的移交段，后续沿原账链结算。
			if owners[mac] == from {
				for _, old := range record.Legacy {
					inherited[old] = true
				}
			}
		}
	}
	record := records[from]
	record.To = to
	for _, mac := range a.RedirectedAliases {
		if records[mac].To == "" && !inherited[mac] {
			record.Legacy = append(record.Legacy, mac)
		}
	}
	record.Parts = append(slices.Clone(record.Parts), part)
	records[from] = record
	return records
}

// 即使没有策略、没有打开月账页，结算日变化也必须同步到移交快照，避免改回后重计。
func (c *limitCtl) advanceHandoffs(ds time.Time, key usageMonthKey) {
	day := ds.Format(time.DateOnly)
	for mac, record := range c.st.Handoffs {
		changed := false
		for i := range record.Parts {
			u := record.Parts[i].Usage
			u.repriceMonth(key, c.st.BillingDay)
			u.rollover(day, key.label, ds, key.start)
			if u != record.Parts[i].Usage {
				if !changed {
					record.Parts = slices.Clone(record.Parts)
					changed = true
				}
				record.Parts[i].Usage = u
			}
		}
		if changed {
			c.st.Handoffs[mac] = record
			c.usageDirty = true
		}
	}
}
