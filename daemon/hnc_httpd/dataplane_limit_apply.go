//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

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
func releaseLimitReservation(dir, mac string, mid int, old map[string]any) error {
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
		if old == nil && len(dm) == 0 {
			delete(root["devices"].(map[string]any), mac)
		}
		return nil
	})
}

// 全部原生写入共享一个事务。仅在设备没有 mark_id 时预留编号。
// 实际限速、离线预设、未满足的手动目标一次性写入，并以最终读回为提交前提。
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
		return limitNativeResult{Busy: true, Cause: err.Error()}
	}
	// 新分配的编号先在锁内清理。设备配置已提交时，即使应用通知失败，
	// 也要在解锁后处理统计和 offload。
	var committed *nativeLimitPlan
	defer func() {
		if res.PendingRepair {
			if err := markLimitRepair(dir); err != nil {
				res.CompensateErr += fmt.Sprintf(" 写入恢复标记失败: %v", err)
				res.mark("repair", actionStepFailed)
			} else if res.Steps["repair"] == "" {
				res.mark("repair", actionStepPending)
			}
		}
		lease.release()
		if committed != nil {
			committed.notifyUnlocked(write.enabled)
		}
	}()

	primary := readHotspotIfaceName(dir)
	ports := activeLimitPorts(dir, primary)
	write.current = func() error {
		if !lease.current() {
			return errors.New("流量控制锁已换代")
		}
		if readHotspotIfaceName(dir) != primary {
			return errors.New("热点主接口已改变")
		}
		if idx := ports.index[primary]; idx > 0 {
			if now, err := nlResolveIfaceIndexFn(primary); err != nil || now != idx {
				return errors.New("热点主接口已换代")
			}
		}
		return nil
	}
	snapshot := readNativeLimitSnapshot(dir, ports, mac, write, &res)
	if snapshot == nil {
		return res
	}
	iface := ports.devicePort(snapshot.client)
	if iface == "" || write.enabled && !snapshot.client.Online {
		return snapshot.saveOffline(dir, mac, down, up, write)
	}
	idx, ifb, ok := nativeLimitLinks(dir, iface, upBps)
	if !ok || ports.index != nil && ports.index[iface] != idx {
		return res
	}

	var ticket *limitRepairTicket
	mid := anyToRuleInt(snapshot.dm["mark_id"])
	if mid < 1 || mid > 99 {
		old := snapshot.dm
		if !write.enabled {
			if old == nil || (!anyToRuleBool(old["limit_enabled"]) && !anyToRuleBool(old["limit_pending_sync"])) {
				return limitNativeResult{OK: true, Detail: "limit cleared"}
			}
			return res
		}
		mid, err = rulesStore.AllocMarkID(dir, mac)
		if err != nil {
			return limitNativeResult{Cause: err.Error()}
		}
		defer func() {
			// 建票之前失败仍可退回编号。建票之后有待恢复的队列必须保留原号。
			if res.OK || ticket != nil && res.PendingRepair || !lease.current() {
				return
			}
			if err := releaseLimitReservation(dir, mac, mid, old); err != nil {
				res.PendingRepair = true
				res.CompensateErr = err.Error()
			}
		}()
		snapshot.dm, snapshot.qos, err = readLimitProfile(dir, mac)
		if err != nil || anyToRuleInt(snapshot.dm["mark_id"]) != mid {
			return res
		}
	}

	plan := nativeLimitPlan{
		dir: dir, mac: mac, mid: mid, downBps: dnBps, upBps: upBps,
		prev: limitPrevKernel{Iface: iface, Ifidx: idx, IfbIdx: ifb, QoS: snapshot.qos},
	}
	if !plan.prepare(snapshot, write.current, &res) {
		return res
	}
	ticket, err = plan.begin(snapshot, &write)
	if err != nil {
		return limitNativeResult{Precondition: err.Error()}
	}
	res = plan.apply(down, up, write, ticket)
	if !res.OK {
		return res
	}

	if plan.apps {
		res.notifyAppLimits(dir)
	}
	if err := write.current(); err != nil {
		return res.lost(err)
	}
	ticket.complete(&res)
	committed = &plan
	return res
}

// 先核对应用占用和设备意图，离线和在线路径均不得覆盖已有的恢复记录。
type nativeLimitSnapshot struct {
	owners appOwners
	client limitLiveDevice
	dm     map[string]any
	qos    tcQoSConfig
	ticket limitRepairTicket
}

func readNativeLimitSnapshot(dir string, ports limitDevicePorts, mac string, write limitWrite, res *limitNativeResult) *nativeLimitSnapshot {
	owners, err := readAppOwners(dir)
	if err != nil {
		res.Precondition = appOwnerConflict().Detail
		res.Cause = err.Error()
		return nil
	}
	client, liveErr := ports.client(dir, mac)
	if liveErr != nil && !write.enabled {
		// 尚未下发任何操作，不能误报回滚失败，也不应走脚本二次变更。
		res.Precondition = limitSnapshotConflict().Detail
		res.Cause = liveErr.Error()
		return nil
	}
	dm, qos, err := readLimitProfile(dir, mac)
	if err != nil {
		res.Cause = err.Error()
		return nil
	}
	if !write.matches(dm) {
		res.Cause = errLimitChanged.Error()
		res.PendingRepair = true
		return nil
	}
	var ticket limitRepairTicket
	if mid := anyToRuleInt(dm["mark_id"]); mid > 0 {
		ticket, err = inspectLimitRepair(dir, mac, mid)
		if err != nil {
			res.Precondition = "未更改限速，无法核对恢复记录: " + err.Error()
			return nil
		}
		if ticket.previous && !canRetryDeviceLimit(dm) {
			res.Busy = true
			res.Cause = "该设备队列仍待逐槽恢复"
			res.mark("slot_repair", actionStepPending)
			return nil
		}
	}
	return &nativeLimitSnapshot{owners: owners, client: client, dm: dm, qos: qos, ticket: ticket}
}

func (s *nativeLimitSnapshot) saveOffline(dir, mac, down, up string, write limitWrite) (res limitNativeResult) {
	if s.ticket.previous {
		// 不消费离线旧票，写入前再次核验同一份活动意图和同代记录。
		write.expected = s.dm
		current := write.current
		write.current = func() error {
			if err := current(); err != nil {
				return err
			}
			return s.ticket.check()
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
		return res
	}
	res.Detail = "limit cleared (offline)"
	if err := markAppLimitsDirtyIfNeeded(dir); err != nil {
		res.OK = false
		res.PendingRepair = true
		res.Cause = "限速配置已清除，通知应用队列失败: " + err.Error()
		res.mark("config", actionStepVerified)
		res.mark("app_limits", actionStepFailed)
	}
	return res
}

func nativeLimitLinks(dir, iface string, upBps uint64) (idx, ifb int, ok bool) {
	idx, err := nlResolveIfaceIndexFn(iface)
	if err != nil || !limitRootLive(dir, iface, idx) || !nlEnsureFWBaseHooksFn() {
		return 0, 0, false
	}
	ifb, _ = nlResolveIfaceIndexFn("ifb0")
	if ifb > 0 {
		return idx, ifb, limitRootLive(dir, "ifb0", ifb)
	}
	if upBps > 0 {
		// IFB 可能尚未初始化。兼容路径负责首次建树及降级决策。
		ifbSup, known := readCapabilityBool(dir, "ifb_supported")
		police, confirmed := readCapabilityBool(dir, "uplink_police_supported")
		if !known || ifbSup || !confirmed || !police {
			return 0, 0, false
		}
	}
	return idx, ifb, true
}

// 队列速率已按本口校准，写回设备配置时仍使用请求中的 Mbps 原值。
type nativeLimitPlan struct {
	dir, mac                  string
	mid                       int
	prev                      limitPrevKernel
	sources                   limitV6Plan
	police                    *policePlan
	downBps, upBps            uint64
	apps, sharedMark, blocked bool
}

func (p *nativeLimitPlan) sharedDown() bool {
	return p.apps || p.prev.SharedUp
}

func (p *nativeLimitPlan) prepare(s *nativeLimitSnapshot, current func() error, res *limitNativeResult) bool {
	dir, mac, mid := p.dir, p.mac, p.mid
	prev := &p.prev
	iface, idx, ifb := prev.Iface, prev.Ifidx, prev.IfbIdx
	if err := current(); err != nil {
		res.Precondition = err.Error()
		return false
	}
	extra, err := hasAdditionalLimitLink(dir, iface, idx, ifb, mid)
	if err != nil {
		res.Precondition = "未能核对其它下游: " + err.Error()
		return false
	}
	if extra {
		// 上次多口写入未核验时先交给守护恢复，不能执行另一笔写入覆盖记录。
		if _, e := os.Lstat(limitRepairPath(dir, mid)); !os.IsNotExist(e) {
			res.Precondition = "旧限速涉及其他接口或代次，等待逐口恢复"
		}
		return false
	}
	// 无 IPv4 的在线设备只使用 MAC/IPv6；旧配置地址可能已被 DHCP 分给其他设备。
	prev.IP = filterActiveSubnetIPv4(iface, s.client.IP)
	prev.Minor, err = htbClassMinorForMid(mid)
	if err != nil {
		return false
	}
	prev.MarkVal, prev.MarkMask = readDeviceMarkSpec(dir, mid)
	p.apps = s.owners.holds(iface, mac, mid, s.dm)
	prev.SharedUp = deviceHasUplinkQdiscOwner(s.dm)
	// 本口设备类与应用重算按接口判断。设备打标和 offload 通知是全局的，
	// 其它下游仅有应用待下发记录时，也不能提前释放这台设备。
	p.sharedMark = prev.SharedUp || s.owners.holds("", mac, mid, s.dm)
	p.blocked = rulesStore.IsBlacklisted(dir, mac)
	if !p.readBaseline(s.dm, res) {
		return false
	}

	p.sources = limitV6Plan{dir: dir, iface: iface, mac: mac, idx: idx, ifb: ifb, mid: mid,
		down: p.downBps > 0 || p.sharedDown() && s.client.Online, previousDown: prev.DownExisted,
		up: ifb > 0 && (p.upBps > 0 || prev.SharedUp), previousUp: prev.UpExisted}
	if err := p.sources.prepare(prev.IP); err != nil {
		if errors.Is(err, errLimitV6BindingConflict) {
			res.Precondition = err.Error()
			return false
		}
		res.Cause = "设备分类基线不可读: " + err.Error()
		return false
	}
	if prev.UpMode == limitUpModePolice && applyNativeIngressPoliceFn == nil {
		// 例如双栈设备无 clsact：在动配置、防火墙和队列之前让脚本接管。
		p.police, err = planNativePolice(dir, iface, mid, mac, prev.IP, prev.MarkVal, prev.MarkMask)
		if err != nil {
			res.Cause = err.Error()
			return false
		}
	}
	return true
}

// 读不回基线则禁止原生改动，以免失败后用配置猜测内核原值。
func (p *nativeLimitPlan) readBaseline(dm map[string]any, res *limitNativeResult) bool {
	prev := &p.prev
	prev.DownScale = prev.QoS.downScale(p.dir, prev.Iface, prev.Ifidx, nil)
	p.downBps = scaledDownBps(p.downBps, prev.DownScale)
	var err error
	prev.DownBps, prev.DownExisted, err = nlReadDeviceClassRate(prev.Ifidx, prev.Minor)
	if err == nil {
		prev.ChildBps, err = limitDefaultChildRate(p.dir, prev.Iface, p.mac, prev.Ifidx, prev.Minor, p.mid, dm)
	}
	if err != nil {
		res.Cause = "下行基线不可读: " + err.Error()
		res.mark(limitStepDown, actionStepUnknown)
		res.PendingRepair = true
		return false
	}
	prev.DownKnown = true
	prev.UpMode = limitUpModeNone
	if prev.IfbIdx > 0 {
		prev.UpMode = limitUpModeIFB
		prev.UpBps, prev.UpExisted, err = nlReadDeviceClassRate(prev.IfbIdx, prev.Minor)
		if err != nil {
			res.Cause = "上行基线不可读: " + err.Error()
			res.mark(limitStepUp, actionStepUnknown)
			res.PendingRepair = true
			return false
		}
		prev.UpKnown = true
	} else if p.upBps > 0 {
		prev.UpMode = limitUpModePolice
	}
	return true
}

// 只有预检后仍持有同一代锁和接口，才可沿用旧票或建立新票。
// 后续内核写入、配置提交和补偿共用同一个身份检查。
func (p *nativeLimitPlan) begin(s *nativeLimitSnapshot, write *limitWrite) (*limitRepairTicket, error) {
	current := write.current
	if err := current(); err != nil {
		return nil, err
	}
	ticket := s.ticket
	if !ticket.previous {
		var err error
		ticket, err = beginLimitRepair(p.dir, p.mac, p.mid)
		if err != nil {
			return nil, fmt.Errorf("未更改限速，无法建立恢复记录: %w", err)
		}
		if ticket.previous {
			return nil, errors.New("未更改限速，预检后出现新的恢复记录")
		}
	}
	write.expected = s.dm
	write.current = func() error {
		if err := current(); err != nil {
			return err
		}
		if i, e := nlResolveIfaceIndexFn(p.prev.Iface); e != nil || i != p.prev.Ifidx {
			return errors.New("热点 ifindex 已变化")
		}
		if i, _ := nlResolveIfaceIndexFn("ifb0"); i != p.prev.IfbIdx {
			return errors.New("上行 ifindex 已变化")
		}
		return ticket.check()
	}
	return &ticket, nil
}

// 失去归属时禁止再写，包括补偿。只留下恢复记录并向调用方报告失败。
func (res limitNativeResult) lost(err error) limitNativeResult {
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

func (p *nativeLimitPlan) compensate(write limitWrite, ticket *limitRepairTicket, res limitNativeResult, step string, cause error) limitNativeResult {
	prev, guard := p.prev, write.current
	res.mark(step, actionStepFailed)
	res.Cause = step + ": " + cause.Error()
	if err := guard(); err != nil {
		return res.lost(err)
	}
	if err := limitAddressCurrent(p.dir, prev.Iface, p.mac, prev.IP); err != nil {
		return res.lost(err)
	}
	limitCompensate(p.dir, prev, &res, p.sharedDown())
	if err := guard(); err != nil {
		return res.lost(err)
	}
	if res.Verified && (res.UpTouched || res.DownTouched && prev.DownExisted) {
		if err := p.sources.verifyRollback(prev, guard); err != nil {
			res.CompensateErr += " 设备分类恢复失败: " + err.Error()
			res.Compensated, res.Verified, res.PendingRepair = false, false, true
		}
		if err := guard(); err != nil {
			return res.lost(err)
		}
	}
	var fwErr error
	if limitRootLive(p.dir, prev.Iface, prev.Ifidx) && limitPortCurrent(p.dir, prev.Iface, prev.Ifidx) {
		rMid, keep := deviceActiveMarkInStore(p.dir, p.mac)
		fwErr = pipeLimitFirewallOnly(p.dir, prev.Iface, p.mac, prev.IP, rMid, keep, rulesStore.IsBlacklisted(p.dir, p.mac))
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
	if res.Compensated && res.Verified && !res.PendingRepair && limitBaselineDrift(prev, write.expected) {
		res.PendingRepair = true
		res.VerifyErr = "已恢复操作前的队列，但原速率与已保存的设置不符"
	}
	if err := guard(); err != nil {
		return res.lost(err)
	}
	ticket.complete(&res)
	return res
}

func (p *nativeLimitPlan) apply(down, up string, write limitWrite, ticket *limitRepairTicket) (res limitNativeResult) {
	guard := write.current
	fail := func(step string, cause error) limitNativeResult {
		return p.compensate(write, ticket, res, step, cause)
	}

	prev := p.prev
	if err := guard(); err != nil {
		return res.lost(err)
	}
	if err := pipeLimitFirewallOnly(p.dir, prev.Iface, p.mac, prev.IP, p.mid, write.enabled || p.sharedMark, p.blocked); err != nil {
		return fail(limitStepFirewall, err)
	}
	res.mark(limitStepFirewall, actionStepApplied)
	if err := guard(); err != nil {
		return res.lost(err)
	}
	res.DownTouched = true
	if err := applyLimitClass(p.dir, prev.Iface, prev.Ifidx, prev.Minor, prev.MarkVal, prev.MarkMask,
		prev.IP, p.downBps, p.sharedDown(), false, prev.QoS); err != nil {
		return fail(limitStepDown, err)
	}
	if err := guard(); err != nil {
		return res.lost(err)
	}
	if prev.ChildBps > 0 {
		ceil := p.downBps
		if ceil == 0 {
			ceil = DefaultHTBRootRateBps
		}
		if err := syncLimitDefaultChild(prev.Ifidx, prev.Minor, p.mid, ceil); err != nil {
			return fail(limitStepDown, err)
		}
	}
	res.mark(limitStepDown, actionStepApplied)

	if err := guard(); err != nil {
		return res.lost(err)
	}
	if !limitRootLive(p.dir, prev.Iface, prev.Ifidx) || !limitPortCurrent(p.dir, prev.Iface, prev.Ifidx) {
		return fail(limitStepUp, errors.New("热点接口身份已变化"))
	}
	if err := limitAddressCurrent(p.dir, prev.Iface, p.mac, prev.IP); err != nil {
		return res.lost(err)
	}
	if prev.IfbIdx > 0 {
		res.UpTouched = true
		if err := applyLimitClass(p.dir, "ifb0", prev.IfbIdx, prev.Minor, prev.MarkVal, prev.MarkMask,
			prev.IP, p.upBps, prev.SharedUp, true, prev.QoS); err != nil {
			return fail(limitStepUp, err)
		}
	}
	if err := guard(); err != nil {
		return res.lost(err)
	}
	if err := p.applyPolice(guard, &res); err != nil {
		return fail(limitStepUp, err)
	}
	if err := guard(); err != nil {
		return res.lost(err)
	}
	if err := p.sources.apply(false, guard); err != nil {
		step := limitStepUp
		if !p.sources.up || errors.Is(err, errLimitDownReadback) {
			step = limitStepDown
		}
		return fail(step, fmt.Errorf("IPv6 设备分类: %w", err))
	}
	if err := checkLimitQueues(p.dir, prev.Iface, p.mac, prev.IP, p.mid, prev.Ifidx, prev.IfbIdx,
		p.downBps, p.upBps, p.sharedDown(), prev.SharedUp, prev.UpMode == limitUpModePolice); err != nil {
		if errors.Is(err, errLimitDownReadback) {
			return fail(limitStepDown, err)
		}
		return fail(limitStepUp, err)
	}
	res.mark(limitStepUp, actionStepApplied)
	if err := guard(); err != nil {
		return res.lost(err)
	}
	if _, err := rulesStore.writeDeviceLimit(p.dir, p.mac, prev.IP, down, up, write); err != nil {
		return fail("config", err)
	}
	if err := guard(); err != nil {
		return res.lost(err)
	}
	res.Verified, res.OK = true, true
	res.Detail = nativeLimitAppliedDetail
	if !write.enabled {
		res.Detail = "limit cleared"
	}
	return res
}

func (p *nativeLimitPlan) applyPolice(guard func() error, res *limitNativeResult) error {
	prev := p.prev
	if prev.UpMode != limitUpModePolice {
		// 即使 ifb0 已恢复，也必须处理旧内核留下的独立 ingress police。
		res.PoliceTouched = checkDevicePolice(p.dir, prev.Iface, p.mac, prev.IP, p.mid, 0) != nil
		if err := clearNativeIngressPoliceFn(p.dir, prev.Iface, p.mid); err != nil {
			res.PoliceTouched = true
			return err
		}
		return nil
	}
	res.UpTouched, res.PoliceTouched = true, true
	var err error
	if p.police != nil {
		p.police.guard = guard
		err = p.police.apply(p.upBps)
	} else {
		err = applyNativeIngressPoliceFn(p.dir, prev.Iface, p.mid, p.mac, prev.IP, p.upBps, prev.MarkVal, prev.MarkMask)
	}
	if errors.Is(err, errLimitPolicePreflight) {
		res.UpTouched, res.PoliceTouched = false, false
	}
	return err
}

// 应用部分按原协议由看门狗重算。先确认通知可交接，避免回包后
// 异步任务失败时向用户显示全部成功，或进程中断丢失本次变更。
func (res *limitNativeResult) notifyAppLimits(dir string) {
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

func (p *nativeLimitPlan) notifyUnlocked(enabled bool) {
	if enabled && validStrictIPv4(p.prev.IP) {
		ensureNativeIPv4StatsRule(resolveIptablesRestoreBin("iptables"), p.prev.IP)
	}
	queueNativeSideEffects(p.dir, p.mac, false)
	if enabled {
		notifyOffloadLimit(p.dir, p.mac, true)
	} else if !p.sharedMark && !p.blocked {
		// 解锁后的副作用期间，其它下游可能已发布应用占用。仅在原设备
		// 仍持有同一编号且所有下游均不再需要打标时，才发解除通知。
		if id, keep := deviceActiveMarkInStore(p.dir, p.mac); id == p.mid && !keep && !rulesStore.IsBlacklisted(p.dir, p.mac) {
			notifyOffloadLimit(p.dir, p.mac, false)
		}
	}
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
