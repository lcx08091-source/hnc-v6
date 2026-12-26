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

// 别名发布是用量归属的提交点。配置与用量先落盘，最后持有叶子别名锁提交。
// 别名提交失败则恢复控制器内存和此前的磁盘副本，避免重试拆分再次扣回同一笔用量。
// 锁序 actionMu → c.mu → macAliasMu，闭包只允许操作别名文件。
func (s *server) commitMergeLedger(a *macMergeArchive, now time.Time, reverse bool, finish func() error) error {
	c := s.limitCtl
	if c == nil || a == nil {
		return finish()
	}
	from, to := a.FromMAC, a.ToMAC
	c.mu.Lock()
	defer c.mu.Unlock()
	beforeFrom, beforeTo := c.st.Devices[from], c.st.Devices[to]
	oldPolicy, newPolicy := c.policies[from], c.policies[to]
	updatePolicies := oldPolicy != nil || reverse && (newPolicy != nil || a.FromSnap.LimitPolicy != nil || a.ToBefore.LimitPolicy != nil)
	updateState := beforeFrom != nil || beforeTo != nil || reverse && (a.FromSnap.CtlState != nil || a.ToBefore.CtlState != nil)
	if !updatePolicies && !updateState {
		return finish()
	}
	oldDirty, oldUsage, oldSaved := c.dirty, c.usageDirty, c.savedAt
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
		if stateFile.existed {
			if _, err = decodePolicyState(stateFile.data); err != nil {
				return err
			}
		}
	}

	old := cloneCtlDevState(beforeFrom)
	next := cloneCtlDevState(beforeTo)
	if reverse {
		old = cloneCtlDevState(a.FromSnap.CtlState)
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
			old = nil
		}
		if next != nil {
			// 目标上的临时限速可能与这次迁入的手动基准数值相同。
			// 不能依赖下一轮仅按数值变化识别用户意图。
			next.Base = mergedManualRule(a)
			next.Adopted = true
		}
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
		replaceMergeEntry(c.st.Devices, from, old)
		replaceMergeEntry(c.st.Devices, to, next)
		err = c.saveStateLocked(now, true)
	}
	stateSaved := updateState && err == nil
	if err == nil {
		err = finish()
	}
	if err == nil {
		delete(c.logged, from)
		delete(c.logged, to)
		c.histAt = time.Time{}
		c.Poke()
		return nil
	}
	replaceMergeEntry(c.policies, from, oldPolicy)
	replaceMergeEntry(c.policies, to, newPolicy)
	replaceMergeEntry(c.st.Devices, from, beforeFrom)
	replaceMergeEntry(c.st.Devices, to, beforeTo)
	c.dirty, c.usageDirty, c.savedAt = oldDirty, oldUsage, oldSaved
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
