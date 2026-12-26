package main

import (
	"log"
	"os"
)

// 逐槽恢复由原有的 tc_manager restore 处理。只有在记录已被恢复方
// 核验并删除后，交互操作才能重用或释放该编号。后台重放本身不可被挡住。
func (d *delayChange) queueRepairOpen() bool {
	if d.mid <= 0 || d.commandDeadline.IsZero() {
		return false
	}
	if d.queueTicket != nil {
		// 只有本次亲自创建且身份未变的记录可供本次写回或补偿。
		return d.queueTicket.check() != nil
	}
	_, err := os.Lstat(limitRepairPath(d.dir, d.mid))
	return !os.IsNotExist(err)
}

// 全量重放跳过没有生效策略的编号。新建或修复裸编号后，若内核操作
// 没有完整回执，必须单独请求核对这个槽。票据不是删除指令，执行端仍要
// 重新取得锁并核验当时的设备、规则、接口和应用持有者。
func (d *delayChange) registerQueueRepair() string {
	if d.queueTicket != nil {
		if d.queueTicket.check() != nil {
			return actionStepFailed
		}
		return actionStepPending
	}
	if !(d.newMID || d.repairedMID) || d.mid < 1 || d.mid > 99 || d.old.active() ||
		d.releaseUncertain || d.releaseStarted {
		return actionStepSkipped
	}
	lease, err := acquireNativeDataplaneLease(d.dir, "queue_repair")
	if err != nil {
		return actionStepFailed
	}
	defer lease.release()
	return d.recordQueueRepair(lease)
}

func bareQueueFields(dm map[string]any) bool {
	return !legacyDeviceLimit(dm) && !anyToRuleBool(dm["limit_enabled"]) &&
		!anyToRuleBool(dm["limit_pending_sync"]) && !anyToRuleBool(dm["delay_pending_sync"]) &&
		!deviceHasUplinkQdiscOwner(dm)
}

// 持 TC 锁时只读规则快照，不能触发自动修复或反向申请 JSON 锁。
func (d *delayChange) bareQueueCurrent() bool {
	root, err := readControlRules(d.dir, nil)
	if err != nil || !ruleSnapshotAvailable(root) || rmacBlacklistedMACSet(root)[d.mac] {
		return false
	}
	dm, _, err := inspectDeviceSlots(root, d.mac)
	return err == nil && dm != nil && d.stillOwns(dm) && bareQueueFields(dm) &&
		!deviceHasApplicationOwner(d.dir, "", d.mac, d.mid, dm)
}

func (d *delayChange) recordQueueRepair(lease *nativeDPLease) string {
	if !d.bareQueueCurrent() {
		return actionStepSkipped
	}
	if !lease.current() {
		return actionStepFailed
	}
	ticket, err := beginLimitRepair(d.dir, d.mac, d.mid)
	if err != nil || ticket.previous || !d.bareQueueCurrent() || !lease.current() || ticket.check() != nil {
		return actionStepFailed
	}
	d.queueTicket = &ticket
	return actionStepPending
}

// 写回期间不持 TC 锁。再次取得锁后，核验本次提交的所有字段及编号，
// 或核验补偿后仍是原来的裸编号。不能凭相同 MAC、编号清掉后来的新票。
func (d *delayChange) completeQueueRepair(fields map[string]any) bool {
	ticket := d.queueTicket
	if ticket == nil {
		return true
	}
	lease, err := acquireNativeDataplaneLease(d.dir, "queue_commit")
	if err != nil {
		return false
	}
	defer lease.release()
	if fields == nil {
		if !d.bareQueueCurrent() {
			return false
		}
	} else {
		root, err := readControlRules(d.dir, nil)
		if err != nil || !ruleSnapshotAvailable(root) || rmacBlacklistedMACSet(root)[d.mac] {
			return false
		}
		dm, _, err := inspectDeviceSlots(root, d.mac)
		if err != nil || dm == nil || anyToRuleInt(dm["mark_id"]) != d.mid ||
			deviceHasApplicationOwner(d.dir, "", d.mac, d.mid, dm) {
			return false
		}
		for k, v := range fields {
			if anyToRuleString(dm[k]) != anyToRuleString(v) {
				return false
			}
		}
	}
	if !d.sameGeneration() || !lease.current() || ticket.check() != nil || os.Remove(ticket.path) != nil {
		return false
	}
	d.queueTicket = nil
	return true
}

// 配置可能已经提交。清票失败时不得再按旧策略删除已启用的队列。
func (d *delayChange) savedQueuePending() actionResp {
	r := actionResp{Error: "partial", Detail: "队列已下发，配置或恢复记录尚未核实，未按旧策略回滚。"}
	return d.queueRepairResult(r, true).withStep("rollback", actionStepSkipped)
}

// 仅已证实未写入或已补偿的失败可以清票，其他情况保留本代记录。
func (d *delayChange) failedQueueResult(r actionResp, settled bool) actionResp {
	if d.queueTicket == nil || settled && d.completeQueueRepair(nil) {
		return r
	}
	return d.queueRepairResult(r, true)
}

// 全局重放通知和单槽恢复记录必须分别报告。清号提交一旦开始就可能
// 在超时后落盘，不能再留下指向已释放编号的旧票。
func (d *delayChange) queueRepairResult(r actionResp, allowTicket bool) actionResp {
	state := actionStepSkipped
	if allowTicket {
		state = d.registerQueueRepair()
		switch state {
		case actionStepFailed:
			r.Detail += " 无法确认该设备的恢复记录，请手动核验队列与打标。"
			log.Printf("设备队列逐槽恢复记录未确认，编号 %d", d.mid)
		case actionStepPending:
			r.Detail += " 已记录该设备的待恢复队列，核验完成前请勿重试。"
		}
	}
	return d.releasePending(r.withStep("slot_repair", state))
}
