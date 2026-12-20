//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 全部原生写入共享一个事务。仅在设备没有 mark_id 时预留编号。
// 实际限速、离线预设、未满足的手动目标一次性写入，并以最终读回为提交前提。
var (
	applyNativeIngressPoliceFn func(string, string, int, string, string, uint64, uint32, uint32) error
	clearNativeIngressPoliceFn = clearNativeIngressPolice
)

func tryNativeRuleSet(dir, mac, down, up string) (string, bool) {
	r := tryNativeRuleSetEx(dir, mac, down, up)
	return r.Detail, r.OK
}

func tryNativeRuleClear(dir, mac string) bool { return tryNativeRuleClearEx(dir, mac).OK }
func tryNativeRuleSetEx(dir, mac, down, up string) limitNativeResult {
	return tryNativeLimit(dir, mac, down, up, limitWrite{enabled: true})
}
func tryNativeRuleClearEx(dir, mac string) limitNativeResult {
	return tryNativeLimit(dir, mac, "0", "0", limitWrite{})
}

func markLimitRepair(dir string) error {
	return writeFileAtomicWithPerm(filepath.Join(dir, "run", "tc_restore_pending"), []byte("limit\n"), 0600)
}

// 释放本次新分配的编号。其它任务已使用该设备时保留编号，绝不覆盖后来写入的字段。
func releaseLimitReservation(dir, mac string, mid int, old map[string]any, existed bool) error {
	return rulesStore.Mutate(dir, func(root map[string]any) error {
		dm, found := getOrEnsureDeviceEntryLocked(root, mac, false)
		if !found || anyToRuleInt(dm["mark_id"]) != mid || deviceNeedsMarkRule(dm) {
			return nil
		}
		for _, key := range []string{"mark_id", "last_seen_persist", "limit_enabled"} {
			if v, ok := old[key]; ok {
				dm[key] = v
			} else {
				delete(dm, key)
			}
		}
		if !existed && len(dm) == 0 {
			delete(root["devices"].(map[string]any), mac)
		}
		return nil
	})
}

func tryNativeLimit(dir, mac, down, up string, write limitWrite) (res limitNativeResult) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !useNativeDataplane(dir) || !macRE.MatchString(mac) || isProtectedMAC(dir, mac) {
		return res
	}
	dnBps, e1 := mbpsStrToBytesPerSec(down)
	upBps, e2 := mbpsStrToBytesPerSec(up)
	if e1 != nil || e2 != nil || write.enabled != (dnBps > 0 || upBps > 0) {
		return res
	}

	op := "set_limit"
	if !write.enabled {
		op = "clear_limit"
	}
	lease, err := acquireNativeDataplaneLease(dir, op)
	if err != nil {
		res.Busy = true
		res.Cause = err.Error()
		return res
	}
	locked := true
	finish := func() {
		if !locked {
			return
		}
		if res.PendingRepair {
			if err := markLimitRepair(dir); err != nil {
				res.CompensateErr += fmt.Sprintf(" 写入恢复标记失败: %v", err)
				res.mark("repair", actionStepFailed)
			} else if res.Steps["repair"] == "" {
				res.mark("repair", actionStepPending)
			}
		}
		locked = false
		lease.release()
	}
	defer finish()

	iface := readHotspotIfaceName(dir)
	current := func() error {
		if !lease.current() {
			return errors.New("流量控制锁已换代")
		}
		if readHotspotIfaceName(dir) != iface {
			return errors.New("热点主接口已改变")
		}
		return nil
	}
	write.current = current
	owners, err := readAppOwners(dir)
	if err != nil {
		res.Precondition = appOwnerConflict().Detail
		res.Cause = err.Error()
		return res
	}
	ip, online, liveErr := currentLimitClient(dir, iface, mac)
	if liveErr != nil && !write.enabled {
		// 尚未下发任何操作，不能误报回滚失败，也不应走脚本二次变更。
		res.Precondition = limitSnapshotConflict().Detail
		res.Cause = liveErr.Error()
		return res
	}
	dm, qos, err := readLimitProfile(dir, mac)
	existed := dm != nil
	if err != nil {
		res.Cause = err.Error()
		return res
	}
	if !write.matches(dm) {
		res.Cause = errLimitChanged.Error()
		res.PendingRepair = true
		return res
	}
	armed := false
	mid := anyToRuleInt(dm["mark_id"])
	var ticket limitRepairTicket
	if mid > 0 {
		ticket, err = inspectLimitRepair(dir, mac, mid)
		if err != nil {
			res.Precondition = "未更改限速，无法核对恢复记录: " + err.Error()
			return res
		}
		if ticket.previous && !canRetryDeviceLimit(dm) {
			res.Busy = true
			res.Cause = "该设备队列仍待逐槽恢复"
			res.mark("slot_repair", actionStepPending)
			return res
		}
	}
	if iface == "" || write.enabled && !online {
		if ticket.previous {
			// 不消费离线旧票，写入前再次核验同一份活动意图和同代记录。
			write.expected = dm
			write.current = func() error {
				if err := current(); err != nil {
					return err
				}
				return ticket.check()
			}
		}
		write.pending = write.enabled
		if _, err := rulesStore.writeDeviceLimit(dir, mac, "", down, up, write); err != nil {
			res.Cause = err.Error()
			res.PendingRepair = errors.Is(err, errLimitChanged)
			if write.current() != nil {
				res.Precondition = res.Cause
			}
			return res
		}
		res.OK = true
		if write.enabled {
			res.Detail = nativeLimitPresetDetail
			res.mark(limitStepDown, actionStepPending)
			res.mark(limitStepUp, actionStepPending)
		} else {
			res.Detail = "limit cleared (offline)"
			if err := markAppLimitsDirtyIfNeeded(dir); err != nil {
				res.OK = false
				res.PendingRepair = true
				res.Cause = "限速配置已清除，通知应用队列失败: " + err.Error()
				res.mark("config", actionStepVerified)
				res.mark("app_limits", actionStepFailed)
			}
		}
		return res
	}
	idx, err := nlResolveIfaceIndexFn(iface)
	if err != nil || !limitRootLive(dir, iface, idx) || !nlEnsureFWBaseHooksFn() {
		return res
	}
	ifb, _ := nlResolveIfaceIndexFn("ifb0")
	if ifb > 0 {
		if !limitRootLive(dir, "ifb0", ifb) {
			return res
		}
	} else if upBps > 0 {
		// IFB 可能尚未初始化。兼容路径负责首次建树及降级决策。
		ifbSup, known := readCapabilityBool(dir, "ifb_supported")
		police, confirmed := readCapabilityBool(dir, "uplink_police_supported")
		if !known || ifbSup || !confirmed || !police {
			return res
		}
	}

	if mid < 1 || mid > 99 {
		if !write.enabled {
			if !existed || (!anyToRuleBool(dm["limit_enabled"]) && !anyToRuleBool(dm["limit_pending_sync"])) {
				res.OK = true
				res.Detail = "limit cleared"
			}
			return res
		}
		old := dm
		mid, err = rulesStore.AllocMarkID(dir, mac)
		if err != nil {
			res.Cause = err.Error()
			return res
		}
		defer func() {
			if !res.OK && (!armed || !res.PendingRepair) && lease.current() {
				if err := releaseLimitReservation(dir, mac, mid, old, existed); err != nil {
					res.PendingRepair = true
					res.CompensateErr = err.Error()
				}
			}
		}()
		dm, qos, err = readLimitProfile(dir, mac)
		if err != nil || anyToRuleInt(dm["mark_id"]) != mid {
			return res
		}
	}
	if err := current(); err != nil {
		res.Precondition = err.Error()
		return res
	}
	extra, err := hasAdditionalLimitLink(dir, iface, idx, ifb, mid)
	if err != nil {
		res.Precondition = "未能核对其它下游: " + err.Error()
		return res
	}
	if extra {
		// 上次多口写入未核验时先交给守护恢复，不能执行另一笔写入覆盖记录。
		if _, e := os.Lstat(limitRepairPath(dir, mid)); !os.IsNotExist(e) {
			res.Precondition = "旧限速涉及其他接口或代次，等待逐口恢复"
		}
		return res
	}
	write.expected = dm
	// 无 IPv4 的在线设备只使用 MAC/IPv6；旧配置地址可能已被 DHCP 分给其他设备。
	ip = filterActiveSubnetIPv4(iface, ip)
	minor, err := htbClassMinorForMid(mid)
	if err != nil {
		return res
	}
	mark, mask := readDeviceMarkSpec(dir, mid)
	apps, sharedUp := owners.holds(iface, mac, mid, dm), deviceHasUplinkQdiscOwner(dm)
	sharedDn := apps || sharedUp
	// 本口设备类与应用重算按接口判断。设备打标和 offload 通知是全局的，
	// 其它下游仅有应用待下发记录时，也不能提前释放这台设备。
	sharedMark := sharedUp || owners.holds("", mac, mid, dm)
	blocked := rulesStore.IsBlacklisted(dir, mac)

	// 读不回基线则禁止原生改动，以免失败后用配置猜测内核原值。
	prev := limitPrevKernel{Iface: iface, Ifidx: idx, IfbIdx: ifb, Minor: minor, MarkVal: mark, MarkMask: mask, IP: ip, SharedUp: sharedUp, UpMode: limitUpModeNone}
	prev.QoS = qos
	prev.DownScale = qos.downScale(dir, iface, idx, nil)
	dnBps = scaledDownBps(dnBps, prev.DownScale)
	prev.DownBps, prev.DownExisted, err = nlReadDeviceClassRate(idx, minor)
	if err == nil {
		prev.ChildBps, err = limitDefaultChildRate(dir, iface, mac, idx, minor, mid, dm)
	}
	if err != nil {
		res.Cause = "下行基线不可读: " + err.Error()
		res.mark(limitStepDown, actionStepUnknown)
		res.PendingRepair = true
		return res
	}
	prev.DownKnown = true
	if ifb > 0 {
		prev.UpMode = limitUpModeIFB
		prev.UpBps, prev.UpExisted, err = nlReadDeviceClassRate(ifb, minor)
		if err != nil {
			res.Cause = "上行基线不可读: " + err.Error()
			res.mark(limitStepUp, actionStepUnknown)
			res.PendingRepair = true
			return res
		}
		prev.UpKnown = true
	} else if upBps > 0 {
		prev.UpMode = limitUpModePolice
	}

	sources := limitV6Plan{dir: dir, iface: iface, mac: mac, idx: idx, ifb: ifb, mid: mid,
		down: dnBps > 0 || sharedDn && online, previousDown: prev.DownExisted,
		up: ifb > 0 && (upBps > 0 || sharedUp), previousUp: prev.UpExisted}
	if err := sources.prepare(ip); err != nil {
		res.Cause = "设备分类基线不可读: " + err.Error()
		return res
	}
	var plan *policePlan
	if prev.UpMode == limitUpModePolice && applyNativeIngressPoliceFn == nil {
		// 例如双栈设备无 clsact：在动配置、防火墙和队列之前让脚本接管。
		plan, err = planNativePolice(dir, iface, mid, mac, ip, mark, mask)
		if err != nil {
			res.Cause = err.Error()
			return res
		}
	}

	if err := current(); err != nil {
		res.Precondition = err.Error()
		return res
	}
	if !ticket.previous {
		ticket, err = beginLimitRepair(dir, mac, mid)
		if err != nil {
			res.Precondition = "未更改限速，无法建立恢复记录: " + err.Error()
			return res
		}
		if ticket.previous {
			res.Precondition = "未更改限速，预检后出现新的恢复记录"
			return res
		}
	}
	armed = true
	guard := func() error {
		if err := current(); err != nil {
			return err
		}
		if i, e := nlResolveIfaceIndexFn(iface); e != nil || i != idx {
			return errors.New("热点 ifindex 已变化")
		}
		if i, _ := nlResolveIfaceIndexFn("ifb0"); i != ifb {
			return errors.New("上行 ifindex 已变化")
		}
		return ticket.check()
	}
	write.current = guard
	lost := func(err error) limitNativeResult {
		res.OK = false
		res.PendingRepair = true
		if res.DownTouched || res.UpTouched {
			res.CompensateErr = "停止后续写入与补偿: " + err.Error()
		} else {
			res.VerifyErr = err.Error()
		}
		res.mark("repair", actionStepFailed)
		return res
	}
	fail := func(step string, cause error) limitNativeResult {
		res.mark(step, actionStepFailed)
		res.Cause = step + ": " + cause.Error()
		if err := guard(); err != nil {
			return lost(err)
		}
		if err := limitAddressCurrent(dir, iface, mac, ip); err != nil {
			return lost(err)
		}
		limitCompensate(dir, prev, &res, sharedDn)
		if err := guard(); err != nil {
			return lost(err)
		}
		if res.Verified && (res.UpTouched || res.DownTouched && prev.DownExisted) {
			if err := sources.verifyRollback(prev, guard); err != nil {
				res.CompensateErr += " 设备分类恢复失败: " + err.Error()
				res.Compensated, res.Verified, res.PendingRepair = false, false, true
			}
			if err := guard(); err != nil {
				return lost(err)
			}
		}
		var fwErr error
		if limitRootLive(dir, iface, idx) && readHotspotIfaceName(dir) == iface {
			rMid, keep := deviceActiveMarkInStore(dir, mac)
			fwErr = pipeLimitFirewallOnly(dir, iface, mac, ip, rMid, keep, rulesStore.IsBlacklisted(dir, mac))
		} else {
			fwErr = errors.New("热点接口或根队列已改变，停止防火墙补偿")
		}
		if fwErr != nil {
			res.CompensateErr += " 防火墙恢复失败: " + fwErr.Error()
			res.PendingRepair = true
			res.Compensated, res.Verified = false, false
		}
		if errors.Is(cause, errLimitChanged) {
			res.PendingRepair = true
		}
		if res.Compensated && res.Verified && !res.PendingRepair && limitBaselineDrift(prev, dm) {
			res.PendingRepair = true
			res.VerifyErr = "已恢复操作前的队列，但原速率与已保存的设置不符"
		}
		if err := guard(); err != nil {
			return lost(err)
		}
		ticket.complete(&res)
		return res
	}

	if err := guard(); err != nil {
		return lost(err)
	}
	if err := pipeLimitFirewallOnly(dir, iface, mac, ip, mid, write.enabled || sharedMark, blocked); err != nil {
		return fail(limitStepFirewall, err)
	}
	res.mark(limitStepFirewall, actionStepApplied)
	if err := guard(); err != nil {
		return lost(err)
	}
	res.DownTouched = true
	if err := applyLimitClass(dir, iface, idx, minor, mark, mask, ip, dnBps, sharedDn, false, qos); err != nil {
		return fail(limitStepDown, err)
	}
	if err := guard(); err != nil {
		return lost(err)
	}
	if prev.ChildBps > 0 {
		ceil := dnBps
		if ceil == 0 {
			ceil = DefaultHTBRootRateBps
		}
		if err := syncLimitDefaultChild(idx, minor, mid, ceil); err != nil {
			return fail(limitStepDown, err)
		}
	}
	res.mark(limitStepDown, actionStepApplied)

	if err := guard(); err != nil {
		return lost(err)
	}
	if !limitRootLive(dir, iface, idx) || readHotspotIfaceName(dir) != iface {
		return fail(limitStepUp, errors.New("热点接口身份已变化"))
	}
	if err := limitAddressCurrent(dir, iface, mac, ip); err != nil {
		return lost(err)
	}
	if ifb > 0 {
		res.UpTouched = true
		if err := applyLimitClass(dir, "ifb0", ifb, minor, mark, mask, ip, upBps, sharedUp, true, qos); err != nil {
			return fail(limitStepUp, err)
		}
	}
	if err := guard(); err != nil {
		return lost(err)
	}
	if prev.UpMode == limitUpModePolice {
		res.UpTouched, res.PoliceTouched = true, true
		if plan != nil {
			plan.guard = guard
			err = plan.apply(upBps)
		} else {
			err = applyNativeIngressPoliceFn(dir, iface, mid, mac, ip, upBps, mark, mask)
		}
		if err != nil {
			if errors.Is(err, errLimitPolicePreflight) {
				res.UpTouched, res.PoliceTouched = false, false
			}
			return fail(limitStepUp, err)
		}
	} else {
		// 即使 ifb0 已恢复，也必须处理旧内核留下的独立 ingress police。
		res.PoliceTouched = checkDevicePolice(dir, iface, mac, ip, mid, 0) != nil
		if err := clearNativeIngressPoliceFn(dir, iface, mid); err != nil {
			res.PoliceTouched = true
			return fail(limitStepUp, err)
		}
	}
	if err := guard(); err != nil {
		return lost(err)
	}
	if err := sources.apply(false, guard); err != nil {
		step := limitStepUp
		if !sources.up || errors.Is(err, errLimitDownReadback) {
			step = limitStepDown
		}
		return fail(step, fmt.Errorf("IPv6 设备分类: %w", err))
	}
	if err := checkLimitQueues(dir, iface, mac, ip, mid, idx, ifb, dnBps, upBps, sharedDn, sharedUp); err != nil {
		if errors.Is(err, errLimitDownReadback) {
			return fail(limitStepDown, err)
		}
		return fail(limitStepUp, err)
	}
	res.mark(limitStepUp, actionStepApplied)
	if err := guard(); err != nil {
		return lost(err)
	}
	if _, err := rulesStore.writeDeviceLimit(dir, mac, ip, down, up, write); err != nil {
		return fail("config", err)
	}
	if err := guard(); err != nil {
		return lost(err)
	}
	res.Verified, res.OK = true, true
	res.Detail = nativeLimitAppliedDetail
	if !write.enabled {
		res.Detail = "limit cleared"
	}
	// 应用部分按原协议由看门狗重算。先确认通知可交接，避免回包后
	// 异步任务失败时向用户显示全部成功，或进程中断丢失本次变更。
	if apps {
		if err := triggerAppLimitApply(dir); err != nil {
			res.OK = false
			res.PendingRepair = true
			res.mark("readback", actionStepVerified)
			res.Cause = "设备限速已核验，应用队列通知失败: " + err.Error()
			res.mark("app_limits", actionStepFailed)
		} else {
			res.mark("app_limits", actionStepPending)
		}
	}
	if err := guard(); err != nil {
		return lost(err)
	}
	ticket.complete(&res)
	finish()
	if write.enabled && validStrictIPv4(ip) {
		ensureNativeIPv4StatsRule(resolveIptablesRestoreBin("iptables"), ip)
	}
	queueNativeSideEffects(dir, mac, false)
	if write.enabled {
		notifyOffloadLimit(dir, mac, true)
	} else if !sharedMark && !blocked {
		// 解锁后的副作用期间，其它下游可能已发布应用占用。仅在原设备
		// 仍持有同一编号且所有下游均不再需要打标时，才发解除通知。
		if id, keep := deviceActiveMarkInStore(dir, mac); id == mid && !keep && !rulesStore.IsBlacklisted(dir, mac) {
			notifyOffloadLimit(dir, mac, false)
		}
	}
	return res
}

func applyLimitClass(dir, iface string, idx int, minor uint16, mark, mask uint32, ip string, rate uint64, shared, up bool, qos tcQoSConfig) error {
	if !limitRootLive(dir, iface, idx) {
		return errors.New("根队列归属已变化")
	}
	if rate == 0 && !shared {
		if err := nlDeleteDevHTBFn(dir, idx, minor, mark, mask); !limitDelAbsent(err) {
			return err
		}
		return nlVerifyDeviceClass(idx, minor, false, 0)
	}
	burst := qos.burst(rate)
	var quantum uint32
	if rate == 0 {
		rate, burst, quantum = DefaultHTBRootRateBps, DefaultHTBRootBurstB, DefaultHTBRootQuantumB
	}
	if err := nlUpsertDevHTBFn(dir, idx, minor, rate, rate, burst, burst, quantum, mark, mask, ip, up); err != nil {
		return err
	}
	return nlVerifyDeviceClass(idx, minor, true, rate)
}
