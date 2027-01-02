package main

import (
	"errors"
	"fmt"
	"time"
)

var errMergeLedgerRollback = errors.New("设备用量账本回退未完成")

func mergedManualRule(a *macMergeArchive) limitRule {
	src, dst := a.FromSnap.Rule, a.ToBefore.Rule
	if src.Limit {
		dst.DownKbit, dst.UpKbit = src.DownKbit, src.UpKbit
	}
	return limitRule{DownKbit: dst.DownKbit, UpKbit: dst.UpKbit, Blocked: src.BL || dst.BL}
}

func replaceMergeEntry[T any](m map[string]*T, key string, entry *T) {
	if entry == nil {
		delete(m, key)
	} else {
		m[key] = entry
	}
}

// 合并后旧地址的账本已移走。如果拆分时又有账本，那是重新上线后
// 独立采到的增量。保留最新基线，避免下一轮跨两次会话作差。
func restoreMergeSource(snapshot, live *ctlDevState, now time.Time, day int) *ctlDevState {
	if snapshot == nil {
		return cloneCtlDevState(live)
	}
	old := cloneCtlDevState(snapshot)
	u := &old.Usage
	if day != 0 {
		// 归档没有参与控制器改结算日，按原账期凭据补做一次。
		u.repriceMonth(newUsageMonthKey(billingPeriodStart(now, day), day), 0)
	}
	if live == nil || live.Usage.DayKey == "" || live.Usage.MonthKey == "" {
		return old
	}
	cur := live.Usage
	u.rollover(cur.DayKey, cur.MonthKey, dayStart(now), billingPeriodStart(now, day).Unix())
	if tr := addCtlUsage(old, live); tr.MonthKey != "" {
		u.Evidence = combinedMonthEvidence(u.Evidence, cur, tr)
	}
	u.HavePrev, u.PrevSampleNS, u.PrevChecked = cur.HavePrev, cur.PrevSampleNS, cur.PrevChecked
	// 重新上线的独立会话不能借用移交前一轮确认的日界。
	u.PrevDayEnd, u.CounterSince = 0, 0
	u.PrevRx, u.PrevTx, u.PrevParts = cur.PrevRx, cur.PrevTx, cur.PrevParts
	u.PrevIP, u.PrevIface, u.PrevBinding = cur.PrevIP, cur.PrevIface, cur.PrevBinding
	u.DayGap, u.MonthGap = firstNonEmptyStr(cur.DayGap, u.DayGap), firstNonEmptyStr(cur.MonthGap, u.MonthGap)
	u.MonthMeasured = u.MonthMeasured || cur.MonthMeasured
	old.LastSeen = max(old.LastSeen, live.LastSeen)
	return old
}

// 分界恰好缺测时，不能把移交后的首次存量直接加给任一方。归还给同一代次后，
// 才能从移交前的实测接续。若恢复样本已在轮询中消费，仍从旧起点核算一次。
func (m *mergeUsage) continueSource(a *macMergeArchive, live *ctlDevState) *ctlDevState {
	src := a.FromSnap.CtlState
	if src == nil || m.day.IsZero() {
		return nil
	}
	u := &src.Usage
	if !u.HavePrev || u.PrevBinding == "" || u.DayGap != pendingCounter && u.MonthGap != pendingCounter ||
		u.DayKey != m.day.Format(time.DateOnly) || u.MonthKey != m.month.Format(time.DateOnly) {
		return nil
	}
	if o, ok := m.rows[a.FromMAC]; ok && !u.sameCounter(o) {
		return nil
	}
	old := cloneCtlDevState(src)
	// 只有 DPI 或重复缺测也能建档，不能让空的计数覆盖移交前的起点。
	if live != nil && !live.Usage.HavePrev && (live.Usage.PrevSampleNS != 0 || live.Usage.DayBytes > 0 || live.Usage.MonthBytes > 0) {
		return nil
	}
	if live != nil && live.Usage.HavePrev {
		cur := live.Usage
		o := devObs{binding: cur.PrevBinding, ip: cur.PrevIP, iface: cur.PrevIface, parts: cur.PrevParts,
			rx: cur.PrevRx, tx: cur.PrevTx, fileStamp: cur.PrevSampleNS, observed: cur.PrevSampleNS / int64(time.Second), loc: m.now.Location()}
		if !u.sameCounter(o) || o.fileStamp < u.PrevSampleNS {
			return nil
		}
		old.Usage.observeMergeCounter(o, m.day, m.month, m.now)
		if satSub(old.Usage.DayBytes, u.DayBytes) < cur.DayBytes || satSub(old.Usage.MonthBytes, u.MonthBytes) < cur.MonthBytes {
			return nil
		}
		old.LastSeen = max(old.LastSeen, live.LastSeen)
	}
	m.part.Continued = true
	return old
}

func (record usageHandoff) matchesArchive(a *macMergeArchive, to string) bool {
	last := record.Parts[len(record.Parts)-1]
	return a != nil && a.ToMAC == to && (record.To == "" || record.To == to) &&
		(len(last.History) == 0 || last.Until == a.MergedAt)
}

// 账本落盘后、别名发布前可能中断。重试须对应同一份归档，已完成的移交或归还
// 只补发别名，不能把重连后的用量再次移走。只有旧版无账本的记录能按纯别名解绑。
func (s *server) mergeLedgerApplied(a *macMergeArchive, from, to string, reverse bool, now int64) (bool, error) {
	c := s.limitCtl
	if c == nil {
		return false, nil
	}
	c.mu.Lock()
	record, ok := c.st.Handoffs[from]
	c.mu.Unlock()
	if !ok {
		return false, nil
	}
	last := record.Parts[len(record.Parts)-1]
	if !reverse && (record.To == "" || now-last.Until > macAliasesTTL) {
		return false, nil
	}
	if !record.matchesArchive(a, to) {
		return false, &mergeErr{"conflict", "设备移交账本与归档不一致，已保留绑定和用量"}
	}
	return !reverse || record.To == "", nil
}

func (c *limitCtl) invalidateMergeLocked(from, to string) {
	delete(c.logged, from)
	delete(c.logged, to)
	c.histAt = time.Time{}
	c.histMonKey = ""
	c.histCredits = nil
	c.histRevision++
	c.Poke()
}

// 别名发布是用量归属的提交点。配置与用量先落盘，最后持有叶子别名锁提交。
// 别名提交失败则恢复控制器内存和此前的磁盘副本，避免重试拆分再次扣回同一笔用量。
// 锁序 actionMu → c.mu → macAliasMu，闭包只允许操作别名文件。
func (s *server) commitMergeLedger(a *macMergeArchive, now time.Time, reverse bool, finish func() error) error {
	c := s.limitCtl
	if c == nil || a == nil {
		return finish()
	}
	from, to := a.FromMAC, a.ToMAC
	var usage mergeUsage
	if !a.resume {
		usage = c.captureHandoff(a, now, reverse)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	beforeFrom, beforeTo := c.st.Devices[from], c.st.Devices[to]
	oldPolicy, newPolicy := c.policies[from], c.policies[to]
	updatePolicies := oldPolicy != nil || reverse && (newPolicy != nil || a.FromSnap.LimitPolicy != nil || a.ToBefore.LimitPolicy != nil)
	_, handedOff := c.st.Handoffs[from]
	updateState := !reverse || handedOff || beforeFrom != nil || beforeTo != nil || a.FromSnap.CtlState != nil || a.ToBefore.CtlState != nil
	if !updatePolicies && !updateState {
		return finish()
	}
	previousHandoffs := c.st.Handoffs
	oldDirty, oldUsage, oldZero, oldSaved := c.dirty, c.usageDirty, c.pendingZero, c.savedAt
	var policyFile, stateFile fileSnap
	var err error
	if updatePolicies {
		if policyFile, err = mergeSnapshot(c.policyPath()); err != nil {
			return err
		}
		if policyFile.existed {
			if _, err = decodePolicyFile(policyFile.data); err != nil {
				return err
			}
		}
	}
	if updateState {
		if stateFile, err = mergeSnapshot(c.statePath()); err != nil {
			return err
		}
		var stored ctlStateFile
		if stateFile.existed {
			if stored, err = decodePolicyState(stateFile.data); err != nil {
				return err
			}
		}
		if a.resume {
			if !previousHandoffs[from].sameTransfer(stored.Handoffs[from]) {
				return errors.New("移交账本已变化，未继续发布别名")
			}
			if err := finish(); err != nil {
				return err
			}
			c.invalidateMergeLocked(from, to)
			return nil
		}
	}

	old := cloneCtlDevState(beforeFrom)
	next := cloneCtlDevState(beforeTo)
	if !reverse && a.priorUsage != nil {
		if old == nil || old.Usage != *a.priorUsage {
			return errors.New("迁移期间流量账本变化，已暂停合并")
		}
		old.Usage = a.FromSnap.CtlState.Usage
		if a.priorTargetUsage != nil {
			if next == nil || next.Usage != *a.priorTargetUsage {
				return errors.New("迁移期间流量账本变化，已暂停合并")
			}
			next.Usage = a.ToBefore.CtlState.Usage
		}
	}
	if reverse {
		live := old
		if live != nil && !usage.day.IsZero() && c.st.BillingDay != 0 {
			live.Usage.advanceMergePeriod(usage.day, usage.month, c.st.BillingDay)
		}
		old = usage.continueSource(a, live)
		if old == nil {
			old = restoreMergeSource(a.FromSnap.CtlState, live, now, c.st.BillingDay)
		}
		if previousHandoffs[from].To == to && old != nil {
			// 分界前的下限仍由分段账本持有，设备本身仅保留重连后的历史。
			var current usageAcc
			if live != nil {
				current = live.Usage
			}
			restored := &old.Usage
			restored.HistDay, restored.HistDayStart = current.HistDay, current.HistDayStart
			restored.HistMonthRx, restored.HistMonthTx, restored.HistMonthStart = current.HistMonthRx, current.HistMonthTx, current.HistMonthStart
			restored.HistMonthLast, restored.HistEarlier = current.HistMonthLast, current.HistEarlier
			restored.HistSources = current.HistSources
		}
		old = usage.settle(from, old)
		if next != nil {
			revertCtlUsageTransfer(next, a.UsageTransferred, a)
			if prior := a.ToBefore.CtlState; prior != nil {
				next.Adopted, next.Base = prior.Adopted, prior.Base
			} else {
				next.Adopted, next.Base = false, limitRule{}
			}
		} else {
			next = cloneCtlDevState(a.ToBefore.CtlState)
		}
	} else {
		if old != nil {
			if next == nil {
				next = &ctlDevState{}
			}
			if actual := mergeCtlUsageWithTransfer(next, old); actual != a.UsageTransferred {
				return errors.New("迁移期间流量账本变化，已暂停合并")
			}
		}
		old = a.sourceBaseline
		if next != nil {
			// 目标上的临时限速可能与这次迁入的手动基准数值相同。
			// 不能依赖下一轮仅按数值变化识别用户意图。
			next.Base = mergedManualRule(a)
			next.Adopted = true
		}
	}
	next = usage.settle(to, next)
	// 移交明细按来源索引。目标即使没有策略、尚未产生首笔增量，也有自己的可信起点。
	if next != nil {
		next.MergeBaseline = next.Usage.HavePrev && next.Usage.PrevBinding != ""
	}
	if updateState {
		current, _, ok := readPolicyRules(s.hncDir)
		if !ok {
			return errors.New("迁移后的规则无法核验")
		}
		for mac, st := range map[string]*ctlDevState{from: old, to: next} {
			if st == nil {
				continue
			}
			st.Applying = nil
			st.LastDesired, st.LastObserved = current[mac].Rule, current[mac].Rule
			st.LastTargetUpKbit = current[mac].TargetUpKbit
			st.resetAttempt()
		}
	}
	if updatePolicies {
		delete(c.policies, from)
		if reverse {
			replaceMergeEntry(c.policies, from, clonePolicy(a.FromSnap.LimitPolicy))
			replaceMergeEntry(c.policies, to, clonePolicy(a.ToBefore.LimitPolicy))
		}
		err = c.savePoliciesLocked()
	}
	policySaved := updatePolicies && err == nil
	if err == nil && updateState {
		c.st.Handoffs = c.st.nextHandoffs(a, reverse, usage.part)
		replaceMergeEntry(c.st.Devices, from, old)
		replaceMergeEntry(c.st.Devices, to, next)
		if !c.st.validHandoffs() {
			err = errors.New("设备用量来源过多或归属冲突")
		} else {
			err = c.saveStateLocked(now, true)
		}
	}
	stateSaved := updateState && err == nil
	if err == nil {
		err = finish()
	}
	if err == nil {
		c.invalidateMergeLocked(from, to)
		return nil
	}
	replaceMergeEntry(c.policies, from, oldPolicy)
	replaceMergeEntry(c.policies, to, newPolicy)
	c.st.Handoffs = previousHandoffs
	replaceMergeEntry(c.st.Devices, from, beforeFrom)
	replaceMergeEntry(c.st.Devices, to, beforeTo)
	c.dirty, c.usageDirty, c.pendingZero, c.savedAt = oldDirty, oldUsage, oldZero, oldSaved
	var rollback error
	if stateSaved {
		rollback = stateFile.restore()
	}
	if policySaved {
		rollback = errors.Join(rollback, policyFile.restore())
	}
	if rollback != nil {
		return errors.Join(err, fmt.Errorf("%w: %v", errMergeLedgerRollback, rollback))
	}
	return err
}
