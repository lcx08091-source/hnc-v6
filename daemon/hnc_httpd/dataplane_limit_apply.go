//go:build linux || android

// dataplane_limit_apply.go — HNC-08: 带步骤记录 / 失败补偿 / 读回核验的单设备限速写入与清理。
//
// 旧实现(tryNativeRuleSet / tryNativeRuleClear)只在失败时回滚配置与防火墙, 不还原已改的内核队列,
// 且忽略部分上行删除 / police 清除的错误。这里改为结构化结果: 记录已完成步骤 → 失败时只补偿本操作
// 拥有的变更 → 读回核验 → 核验不过明确标为待修复(禁止静默成功)。

package main

import (
	"fmt"
	"strings"
)

// 测试注入点(生产实现不变): police 下发 / 清除的替身, 供 HNC-08 故障注入用例使用。
var (
	applyNativeIngressPoliceFn = applyNativeIngressPolice
	clearNativeIngressPoliceFn = clearNativeIngressPolice
)

// tryNativeRuleSet 旧签名包装: 只有「全部步骤生效」才算成功。
func tryNativeRuleSet(hncDir, mac, dnMbps, upMbps string) (string, bool) {
	res := tryNativeRuleSetEx(hncDir, mac, dnMbps, upMbps)
	return res.Detail, res.OK
}

// tryNativeRuleClear 旧签名包装。
func tryNativeRuleClear(hncDir, mac string) bool {
	return tryNativeRuleClearEx(hncDir, mac).OK
}

// tryNativeRuleSetEx 通过 Go 原生 RTNetlink + 双栈 iptables-restore --noflush 执行单设备调速。
//   - 热点未开启或设备离线: 原子持久化限速预设(limit_pending_sync=true), 返回待同步;
//   - 在线执行: 记录已完成步骤; 任何内核步骤失败都回滚配置, 并只还原本操作改过的内核方向,
//     随后读回核验; 补偿或核验失败 → PendingRepair(明确标为待修复, 禁止静默成功)。
func tryNativeRuleSetEx(hncDir, mac, dnMbps, upMbps string) limitNativeResult {
	res := limitNativeResult{}
	if !useNativeDataplane(hncDir) {
		return res
	}
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return res
	}
	dnBps, err1 := mbpsStrToBytesPerSec(dnMbps)
	upBps, err2 := mbpsStrToBytesPerSec(upMbps)
	if err1 != nil || err2 != nil || (dnBps == 0 && upBps == 0) {
		return res
	}

	iface := readHotspotIfaceName(hncDir)
	liveIP, devOnline := isDeviceCurrentlyOnlineForLimit(hncDir, iface, mac)
	if iface == "" || !devOnline {
		unlockPreset, pErr := acquireNativeDataplaneLock(hncDir, "preset_limit")
		if pErr != nil {
			return res
		}
		defer unlockPreset()
		mid, uErr := rulesStore.UpdateDeviceLimit(hncDir, mac, "", dnMbps, upMbps, true)
		if uErr != nil || mid < 1 || mid > 99 {
			return res
		}
		_ = rulesStore.SetDeviceField(hncDir, mac, "limit_pending_sync", true)
		res.OK = true
		res.Detail = nativeLimitPresetDetail
		res.mark(limitStepDown, actionStepPending)
		res.mark(limitStepUp, actionStepPending)
		return res
	}

	if !nlEnsureFWBaseHooksFn() {
		return res
	}
	ifidx, err := nlResolveIfaceIndexFn(iface)
	if err != nil || ifidx <= 0 {
		return res
	}

	unlock, lockErr := acquireNativeDataplaneLock(hncDir, "set_limit")
	if lockErr != nil {
		return res
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()

	// 上行目标在动任何内核状态之前就解析好: 既是执行目标, 也是补偿基线。
	upIfbIdx := 0
	upPolice := false
	if upBps > 0 {
		idx, uErr := nlResolveIfaceIndexFn("ifb0")
		if uErr == nil && idx > 0 {
			upClasses, dErr := nlDumpClassesForRuleFn(idx)
			if dErr != nil || len(upClasses) == 0 {
				return res
			}
			upIfbIdx = idx
		} else {
			// 若设备支持 IFB(或能力尚未探明)但 ifb0 尚未建好, 交由脚本完成首次挂载
			ifbSup, ifbKnown := readCapabilityBool(hncDir, "ifb_supported")
			if !ifbKnown || ifbSup {
				return res
			}
			if polSup, polKnown := readCapabilityBool(hncDir, "uplink_police_supported"); polKnown && polSup {
				upPolice = true
			} else {
				return res
			}
		}
	} else {
		if idx, uErr := nlResolveIfaceIndexFn("ifb0"); uErr == nil && idx > 0 {
			upIfbIdx = idx
		} else if polSup, polKnown := readCapabilityBool(hncDir, "uplink_police_supported"); polKnown && polSup {
			upPolice = true
		}
	}

	prevDM, prevExisted, _ := rulesStore.GetDeviceMap(hncDir, mac)
	prevMid := anyToRuleInt(prevDM["mark_id"])
	rollbackCfg := func(fwTouched bool) {
		restoreDeviceMapSnapshot(hncDir, mac, prevDM, prevExisted)
		if fwTouched {
			rMid, rKeep := deviceActiveMarkInStore(hncDir, mac)
			rBlocked := rulesStore.IsBlacklisted(hncDir, mac)
			rIP := liveIP
			if rIP == "" {
				rIP = strings.TrimSpace(anyToRuleString(prevDM["ip"]))
			}
			rIP = filterActiveSubnetIPv4(iface, rIP)
			_ = pipeFirewallOnly(hncDir, iface, mac, rIP, rMid, rKeep, rBlocked)
		}
	}

	ip := liveIP
	if ip == "" {
		ip = lookupCurrentDeviceIP(hncDir, mac)
	}
	mid, err := rulesStore.UpdateDeviceLimit(hncDir, mac, ip, dnMbps, upMbps, true)
	if err != nil || mid < 1 || mid > 99 {
		rollbackCfg(false)
		res.Cause = "配置写入失败"
		return res
	}
	deleteDeviceRuleField(hncDir, mac, "limit_pending_sync")

	if ip == "" {
		ip, _ = rulesStore.GetDeviceField(hncDir, mac, "ip")
	}
	ip = filterActiveSubnetIPv4(iface, ip)
	minor, err := htbClassMinorForMid(mid)
	if err != nil {
		rollbackCfg(false)
		res.Cause = "mid 非法"
		return res
	}
	markVal, markMask := readDeviceMarkSpec(hncDir, mid)
	alreadyBlocked := rulesStore.IsBlacklisted(hncDir, mac)

	// HNC-08: 记录本次操作之前的有效内核状态(补偿基线), 必须在动内核之前采集。
	prev := limitPrevKernel{
		Iface: iface, Ifidx: ifidx, IfbIdx: upIfbIdx, Minor: minor,
		MarkVal: markVal, MarkMask: markMask, IP: ip,
	}
	if rate, existed, rErr := nlReadDeviceClassRate(ifidx, minor); rErr == nil {
		prev.DownKnown, prev.DownExisted, prev.DownBps = true, existed, rate
	}
	switch {
	case upIfbIdx > 0:
		prev.UpMode = limitUpModeIFB
		if rate, existed, rErr := nlReadDeviceClassRate(upIfbIdx, minor); rErr == nil {
			prev.UpKnown, prev.UpExisted, prev.UpBps = true, existed, rate
		}
	case upPolice:
		prev.UpMode = limitUpModePolice
	default:
		prev.UpMode = limitUpModeNone
	}

	// fail: 失败统一出口 —— 回滚配置 + 只还原本操作改过的内核方向 + 读回核验。
	fail := func(cause string, fwTouched bool) limitNativeResult {
		res.Cause = cause
		rollbackCfg(fwTouched)
		keepSecondary := prevExisted && prevMid >= 1 && prevMid <= 99 &&
			deviceHasSecondaryQdiscOwner(hncDir, iface, mac, prevMid, prevDM)
		limitCompensate(hncDir, prev, &res, keepSecondary)
		return res
	}

	if err := pipeFirewallOnly(hncDir, iface, mac, ip, mid, true, alreadyBlocked); err != nil {
		res.mark(limitStepFirewall, actionStepFailed)
		return fail("防火墙提交失败: "+err.Error(), false)
	}
	res.mark(limitStepFirewall, actionStepApplied)
	if validStrictIPv4(ip) {
		ensureNativeIPv4StatsRule(resolveIptablesRestoreBin("iptables"), ip)
	}

	curDM, _, _ := rulesStore.GetDeviceMap(hncDir, mac)
	// HNC-08: 一旦开始动下行方向就记为「本操作已触碰」—— 即便写入中途出错,
	// 也要按上一次有效状态补偿(补偿幂等: 已处于目标态则跳过, 不会重复写入)。
	res.DownTouched = true
	if dnBps > 0 {
		if err := nlUpsertDevHTBFn(hncDir, ifidx, minor, dnBps, dnBps, 0, 0, 0, markVal, markMask, ip, false); err != nil {
			res.mark(limitStepDown, actionStepFailed)
			return fail("下行队列下发失败: "+err.Error(), true)
		}
		res.DownTouched = true
		res.mark(limitStepDown, actionStepApplied)
		nlRefreshAppLimitDefaultClassIfPresent(hncDir, iface, mac, ifidx, minor, mid, dnBps, curDM)
	} else if deviceHasSecondaryQdiscOwner(hncDir, iface, mac, mid, curDM) {
		// 存在 delay / sqm / app_qos / app_limits 二级子树持有者: 只恢复默认速率, 绝不删共享队列。
		if err := nlUpsertDevHTBFn(
			hncDir, ifidx, minor,
			DefaultHTBRootRateBps, DefaultHTBRootRateBps,
			DefaultHTBRootBurstB, DefaultHTBRootBurstB, DefaultHTBRootQuantumB,
			markVal, markMask, ip, false,
		); err != nil {
			res.mark(limitStepDown, actionStepFailed)
			return fail("下行恢复默认速率失败: "+err.Error(), true)
		}
		res.DownTouched = true
		res.mark(limitStepDown, actionStepApplied)
		nlRefreshAppLimitDefaultClassIfPresent(hncDir, iface, mac, ifidx, minor, mid, DefaultHTBRootRateBps, curDM)
	} else {
		if err := nlDeleteDevHTBFn(ifidx, minor, markVal, markMask); !limitDelAbsent(err) {
			res.mark(limitStepDown, actionStepFailed)
			return fail("下行队列删除失败: "+err.Error(), true)
		}
		res.DownTouched = true
		res.mark(limitStepDown, actionStepApplied)
	}

	switch {
	case upBps > 0 && upIfbIdx > 0:
		res.UpTouched = true
		if err := nlUpsertDevHTBFn(hncDir, upIfbIdx, minor, upBps, upBps, 0, 0, 0, markVal, markMask, ip, true); err != nil {
			res.mark(limitStepUp, actionStepFailed)
			return fail("上行队列下发失败: "+err.Error(), true)
		}
		res.UpTouched = true
		res.mark(limitStepUp, actionStepApplied)
	case upBps > 0 && upPolice:
		res.UpTouched = true
		if err := applyNativeIngressPoliceFn(hncDir, iface, mid, mac, ip, upBps, markVal, markMask); err != nil {
			res.mark(limitStepUp, actionStepFailed)
			// police 路径读不回上一次状态 → limitCompensate 明确标为待修复(可重试)。
			return fail("上行 police 下发失败: "+err.Error(), true)
		}
		res.mark(limitStepUp, actionStepApplied)
	case upBps == 0 && upIfbIdx > 0:
		res.UpTouched = true
		if deviceHasDelayOwner(curDM) {
			if err := nlUpsertDevHTBFn(
				hncDir, upIfbIdx, minor,
				DefaultHTBRootRateBps, DefaultHTBRootRateBps,
				DefaultHTBRootBurstB, DefaultHTBRootBurstB, DefaultHTBRootQuantumB,
				markVal, markMask, ip, true,
			); err != nil {
				res.mark(limitStepUp, actionStepFailed)
				return fail("上行恢复默认速率失败: "+err.Error(), true)
			}
		} else if err := nlDeleteDevHTBFn(upIfbIdx, minor, markVal, markMask); !limitDelAbsent(err) {
			res.mark(limitStepUp, actionStepFailed)
			return fail("上行队列删除失败: "+err.Error(), true)
		}
		res.UpTouched = true
		res.mark(limitStepUp, actionStepApplied)
	case upBps == 0 && upPolice:
		res.UpTouched = true
		if err := clearNativeIngressPoliceFn(hncDir, iface, mid); err != nil {
			res.mark(limitStepUp, actionStepFailed)
			return fail("上行 police 清除失败: "+err.Error(), true)
		}
		res.UpTouched = true
		res.mark(limitStepUp, actionStepApplied)
	}

	locked = false
	unlock()

	syncNativeDataplaneSideEffects(hncDir, mac)
	notifyOffloadLimit(hncDir, mac, true)
	res.OK = true
	res.Detail = nativeLimitAppliedDetail
	return res
}

// tryNativeRuleClearEx 清除单设备限速(保留黑名单或独立延迟/SQM/QoS/app_limits 状态)。
// 清理时区分「已不存在」与「真实失败」; 真实失败按上一次有效状态补偿并读回核验。
func tryNativeRuleClearEx(hncDir, mac string) limitNativeResult {
	res := limitNativeResult{}
	if !useNativeDataplane(hncDir) {
		return res
	}
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return res
	}
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
		unlockOff, lErr := acquireNativeDataplaneLock(hncDir, "clear_limit_offline")
		if lErr != nil {
			return res
		}
		defer unlockOff()
		if _, err := rulesStore.UpdateDeviceLimit(hncDir, mac, "", "0", "0", false); err != nil {
			return res
		}
		deleteDeviceRuleField(hncDir, mac, "limit_pending_sync")
		markAppLimitsDirtyIfNeeded(hncDir)
		res.OK = true
		res.Detail = "limit cleared (offline)"
		return res
	}
	if !nlEnsureFWBaseHooksFn() {
		return res
	}
	ifidx, err := nlResolveIfaceIndexFn(iface)
	if err != nil || ifidx <= 0 {
		return res
	}

	unlock, lockErr := acquireNativeDataplaneLock(hncDir, "clear_limit")
	if lockErr != nil {
		return res
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()

	prevDM, prevExisted, _ := rulesStore.GetDeviceMap(hncDir, mac)
	mid := anyToRuleInt(prevDM["mark_id"])
	ip := lookupCurrentDeviceIP(hncDir, mac)
	if ip == "" {
		ip = strings.TrimSpace(anyToRuleString(prevDM["ip"]))
	}
	ip = filterActiveSubnetIPv4(iface, ip)

	if _, err := rulesStore.UpdateDeviceLimit(hncDir, mac, ip, "0", "0", false); err != nil {
		return res
	}
	deleteDeviceRuleField(hncDir, mac, "limit_pending_sync")

	curDM, _, _ := rulesStore.GetDeviceMap(hncDir, mac)
	keepSecondary := deviceHasSecondaryQdiscOwner(hncDir, iface, mac, mid, curDM)
	alreadyBlocked := rulesStore.IsBlacklisted(hncDir, mac)

	rollbackCfg := func(fwTouched bool) {
		restoreDeviceMapSnapshot(hncDir, mac, prevDM, prevExisted)
		if fwTouched {
			rMid, rKeep := deviceActiveMarkInStore(hncDir, mac)
			rBlocked := rulesStore.IsBlacklisted(hncDir, mac)
			_ = pipeFirewallOnly(hncDir, iface, mac, ip, rMid, rKeep, rBlocked)
		}
	}

	var prev limitPrevKernel
	var minor uint16
	validMid := mid >= 1 && mid <= 99
	if validMid {
		if m, mErr := htbClassMinorForMid(mid); mErr == nil {
			minor = m
			markVal, markMask := readDeviceMarkSpec(hncDir, mid)
			prev = limitPrevKernel{
				Iface: iface, Ifidx: ifidx, Minor: minor,
				MarkVal: markVal, MarkMask: markMask, IP: ip,
			}
			if rate, existed, rErr := nlReadDeviceClassRate(ifidx, minor); rErr == nil {
				prev.DownKnown, prev.DownExisted, prev.DownBps = true, existed, rate
			}
			if idx, uErr := nlResolveIfaceIndexFn("ifb0"); uErr == nil && idx > 0 {
				prev.IfbIdx = idx
				prev.UpMode = limitUpModeIFB
				if rate, existed, rErr := nlReadDeviceClassRate(idx, minor); rErr == nil {
					prev.UpKnown, prev.UpExisted, prev.UpBps = true, existed, rate
				}
			} else {
				prev.UpMode = limitUpModePolice
			}
		} else {
			validMid = false
		}
	}

	fail := func(cause string, fwTouched bool) limitNativeResult {
		res.Cause = cause
		rollbackCfg(fwTouched)
		limitCompensate(hncDir, prev, &res, keepSecondary)
		return res
	}

	if err := pipeFirewallOnly(hncDir, iface, mac, ip, mid, keepSecondary && validMid, alreadyBlocked); err != nil {
		res.mark(limitStepFirewall, actionStepFailed)
		return fail("防火墙提交失败: "+err.Error(), false)
	}
	res.mark(limitStepFirewall, actionStepApplied)

	if validMid {
		res.DownTouched = true
		markVal, markMask := prev.MarkVal, prev.MarkMask
		if keepSecondary {
			// 保留根 fw/u32 过滤器与二级子树, 将 1:<cid> 自身及已存在的 1:9eXX 同步恢复为默认 1000mbit(禁发 RTM_DELTCLASS)
			if err := nlUpsertDevHTBFn(
				hncDir, ifidx, minor,
				DefaultHTBRootRateBps, DefaultHTBRootRateBps,
				DefaultHTBRootBurstB, DefaultHTBRootBurstB, DefaultHTBRootQuantumB,
				markVal, markMask, ip, false,
			); err != nil {
				res.mark(limitStepDown, actionStepFailed)
				return fail("下行恢复默认速率失败: "+err.Error(), true)
			}
			res.DownTouched = true
			res.mark(limitStepDown, actionStepApplied)
			nlRefreshAppLimitDefaultClassIfPresent(hncDir, iface, mac, ifidx, minor, mid, DefaultHTBRootRateBps, curDM)
			res.UpTouched = true
			if prev.IfbIdx > 0 {
				if deviceHasDelayOwner(curDM) {
					if err := nlUpsertDevHTBFn(
						hncDir, prev.IfbIdx, minor,
						DefaultHTBRootRateBps, DefaultHTBRootRateBps,
						DefaultHTBRootBurstB, DefaultHTBRootBurstB, DefaultHTBRootQuantumB,
						markVal, markMask, ip, true,
					); err != nil {
						res.mark(limitStepUp, actionStepFailed)
						return fail("上行恢复默认速率失败: "+err.Error(), true)
					}
				} else if err := nlDeleteDevHTBFn(prev.IfbIdx, minor, markVal, markMask); !limitDelAbsent(err) {
					res.mark(limitStepUp, actionStepFailed)
					return fail("上行队列删除失败: "+err.Error(), true)
				}
			} else if err := clearNativeIngressPoliceFn(hncDir, iface, mid); err != nil {
				res.mark(limitStepUp, actionStepFailed)
				return fail("上行 police 清除失败: "+err.Error(), true)
			}
			res.UpTouched = true
			res.mark(limitStepUp, actionStepApplied)
		} else {
			if err := nlDeleteDevHTBFn(ifidx, minor, markVal, markMask); !limitDelAbsent(err) {
				res.mark(limitStepDown, actionStepFailed)
				return fail("下行队列删除失败: "+err.Error(), true)
			}
			res.DownTouched = true
			res.mark(limitStepDown, actionStepApplied)
			res.UpTouched = true
			if prev.IfbIdx > 0 {
				if err := nlDeleteDevHTBFn(prev.IfbIdx, minor, markVal, markMask); !limitDelAbsent(err) {
					res.mark(limitStepUp, actionStepFailed)
					return fail("上行队列删除失败: "+err.Error(), true)
				}
			} else if err := clearNativeIngressPoliceFn(hncDir, iface, mid); err != nil {
				res.mark(limitStepUp, actionStepFailed)
				return fail("上行 police 清除失败: "+err.Error(), true)
			}
			res.UpTouched = true
			res.mark(limitStepUp, actionStepApplied)
		}
	}

	locked = false
	unlock()

	syncNativeDataplaneSideEffects(hncDir, mac)
	if !keepSecondary && !alreadyBlocked {
		notifyOffloadLimit(hncDir, mac, false)
	}
	res.OK = true
	res.Detail = "limit cleared"
	return res
}

var _ = fmt.Sprintf
