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
	_, err := os.Lstat(limitRepairPath(d.dir, d.mid))
	return !os.IsNotExist(err)
}

// 全量重放跳过没有生效策略的编号。新建或修复裸编号后，若内核操作
// 没有完整回执，必须单独请求核对这个槽。票据不是删除指令，执行端仍要
// 重新取得锁并核验当时的设备、规则、接口和应用持有者。
func (d *delayChange) registerQueueRepair() string {
	if !(d.newMID || d.repairedMID) || d.mid < 1 || d.mid > 99 || d.old.active() ||
		d.releaseUncertain || d.releaseStarted {
		return actionStepSkipped
	}
	lease, err := acquireNativeDataplaneLease(d.dir, "queue_repair")
	if err != nil {
		return actionStepFailed
	}
	defer lease.release()
	// 持 TC 锁时只读规则快照，不能触发自动修复或反向申请 JSON 锁。
	eligible := func() bool {
		root, e := readControlRules(d.dir, nil)
		if e != nil || !ruleSnapshotAvailable(root) || rmacBlacklistedMACSet(root)[d.mac] {
			return false
		}
		dm, _, e := inspectDeviceSlots(root, d.mac)
		return e == nil && dm != nil && d.stillOwns(dm) && !legacyDeviceLimit(dm) &&
			!anyToRuleBool(dm["limit_enabled"]) && !anyToRuleBool(dm["limit_pending_sync"]) &&
			!anyToRuleBool(dm["delay_pending_sync"]) && !deviceHasSecondaryQdiscOwner(d.dir, "", d.mac, d.mid, dm)
	}
	if !eligible() {
		return actionStepSkipped
	}
	if !lease.current() {
		return actionStepFailed
	}
	ticket, err := beginLimitRepair(d.dir, d.mac, d.mid)
	if err != nil || !eligible() || !lease.current() || ticket.check() != nil {
		return actionStepFailed
	}
	return actionStepPending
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
