//go:build linux || android

// dataplane_limit_native.go — HNC-08: 单设备限速原生写入的步骤记录 / 补偿 / 读回核验。
//
// 与 dataplane_netlink.go 同构建标签; 判定类型见 dataplane_limit_result.go(跨平台共享)。

package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// nlReadDeviceClassRate 读回 ifindex 上 1:<minor> 的当前速率(补偿基线与核验)。
func nlReadDeviceClassRate(ifidx int, minor uint16) (uint64, bool, error) {
	return nlReadDeviceClassTerms(ifidx, minor, false, false)
}

// 补偿前允许读到尚未修复的旧状态，提交后的核验则不能只看 ceil。
func nlReadDeviceClassTerms(ifidx int, minor uint16, verify, allowEmpty bool) (uint64, bool, error) {
	if ifidx <= 0 {
		return 0, false, fmt.Errorf("nlReadDeviceClassRate: invalid ifindex %d", ifidx)
	}
	classes, err := nlDumpClassesForRuleFn(ifidx)
	if err != nil {
		return 0, false, err
	}
	// 仅在核对未使用且没有共享队列的方向时，完整空表才足以证明无残留。
	if allowEmpty && classes != nil && len(classes) == 0 {
		return 0, false, nil
	}
	if _, ok := classes["1:1"]; !ok {
		return 0, false, errors.New("HTB 根类不存在或读取不完整")
	}
	id := formatTCHandle(rtnlHtbRootMaj | uint32(minor))
	st, ok := classes[id]
	if !ok {
		return 0, false, nil
	}
	if minor == 1 {
		if st.RateBps != 0 && st.CeilBps != 0 && st.RateBps != st.CeilBps {
			return 0, false, errors.New("tc: 根类保证与上限不一致")
		}
		if st.CeilBps != DefaultHTBRootRateBps || htbSharedDefault(classes["1:9999"]) {
			if err := verifyHTBTree(*flagHNCDir, -1, ifidx, classes, st.CeilBps); err != nil {
				return 0, false, err
			}
		}
	}
	if _, device := midFromHTBClassMinor(minor); verify && device && st.CeilBps > htbSharedRate {
		if htbSharedDefault(classes["1:9999"]) != (st.RateBps == htbSharedRate) {
			return 0, false, fmt.Errorf("tc: %s 保底与根策略不一致", id)
		}
	}
	rate := st.CeilBps
	if rate == 0 {
		rate = st.RateBps
	}
	if rate == 0 {
		return 0, false, fmt.Errorf("class %s: rate unavailable", id)
	}
	return rate, true, nil
}

func nlReadDeviceClassState(ifidx int, minor uint16) (rate uint64, existed bool, unavailable bool) {
	rate, existed, err := nlReadDeviceClassRate(ifidx, minor)
	return rate, existed, err != nil
}

// nlVerifyDeviceClass 读回核验某个方向是否处于期望状态。
func nlVerifyDeviceClass(ifidx int, minor uint16, wantExist bool, wantBps uint64) error {
	rate, existed, err := nlReadDeviceClassTerms(ifidx, minor, wantExist, false)
	if err != nil {
		return fmt.Errorf("readback failed: %w", err)
	}
	if wantExist {
		if !existed {
			return fmt.Errorf("class 1:%x missing", minor)
		}
		if wantBps > 0 && !limitRateMatch(rate, wantBps) {
			return fmt.Errorf("class 1:%x rate=%d want=%d", minor, rate, wantBps)
		}
		return nil
	}
	if existed {
		return fmt.Errorf("class 1:%x should be absent, still present (rate=%d)", minor, rate)
	}
	return nil
}

// limitRestoreTarget 计算某个方向补偿后应处的状态。
// keepSecondary=true 时(存在 delay / SQM / App QoS / app_limits 共享子树)只恢复默认速率, 绝不删共享队列。
func limitRestoreTarget(prevExisted bool, prevBps uint64, keepSecondary bool) (bool, uint64) {
	if prevExisted && prevBps > 0 {
		return true, prevBps
	}
	if keepSecondary {
		return true, DefaultHTBRootRateBps
	}
	return false, 0
}

// nlRestoreDeviceClasses 补偿: 只还原本操作改过的方向到上一次有效状态。
// 幂等: 已经处于目标态则跳过, 不重复执行旧补偿。
func nlRestoreDeviceClasses(hncDir string, prev limitPrevKernel, down, up, keepSecondary bool) error {
	var errs []string
	restoreOne := func(ifidx int, isUplink, known, prevExisted bool, prevBps uint64) {
		if !known || ifidx <= 0 {
			return
		}
		dir := "down"
		if isUplink {
			dir = "up"
		}
		shared := keepSecondary
		if isUplink {
			shared = prev.SharedUp
		}
		wantExist, wantBps := limitRestoreTarget(prevExisted, prevBps, shared)
		// 幂等: 已处于上一次有效状态则不再重复补偿。
		if curRate, curExist, rErr := nlReadDeviceClassRate(ifidx, prev.Minor); rErr == nil {
			if curExist == wantExist && (!wantExist || limitRateMatch(curRate, wantBps)) {
				return
			}
		}
		switch {
		case wantExist && wantBps == DefaultHTBRootRateBps && !prevExisted:
			if err := nlUpsertDevHTBFn(hncDir, ifidx, prev.Minor, DefaultHTBRootRateBps, DefaultHTBRootRateBps, DefaultHTBRootBurstB, DefaultHTBRootBurstB, DefaultHTBRootQuantumB, prev.MarkVal, prev.MarkMask, prev.IP, isUplink); err != nil {
				errs = append(errs, fmt.Sprintf("%s restore default: %v", dir, err))
			}
		case wantExist:
			burst := prev.QoS.burst(wantBps)
			if err := nlUpsertDevHTBFn(hncDir, ifidx, prev.Minor, wantBps, wantBps, burst, burst, 0, prev.MarkVal, prev.MarkMask, prev.IP, isUplink); err != nil {
				errs = append(errs, fmt.Sprintf("%s restore rate: %v", dir, err))
			}
		default:
			if err := nlDeleteDevHTBFn(hncDir, ifidx, prev.Minor, prev.MarkVal, prev.MarkMask); !limitDelAbsent(err) {
				errs = append(errs, fmt.Sprintf("%s delete: %v", dir, err))
			}
		}
	}
	if down {
		restoreOne(prev.Ifidx, false, prev.DownKnown, prev.DownExisted, prev.DownBps)
	}
	if up && prev.UpMode == limitUpModeIFB {
		restoreOne(prev.IfbIdx, true, prev.UpKnown, prev.UpExisted, prev.UpBps)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// nlVerifyRestoredClasses 读回核验是否已回到上一次有效状态。
func nlVerifyRestoredClasses(prev limitPrevKernel, down, up, keepSecondary bool) error {
	var errs []string
	if down && prev.DownKnown {
		wantExist, wantBps := limitRestoreTarget(prev.DownExisted, prev.DownBps, keepSecondary)
		if err := nlVerifyDeviceClass(prev.Ifidx, prev.Minor, wantExist, wantBps); err != nil {
			errs = append(errs, "down: "+err.Error())
		}
	}
	if up && prev.UpKnown && prev.UpMode == limitUpModeIFB {
		wantExist, wantBps := limitRestoreTarget(prev.UpExisted, prev.UpBps, prev.SharedUp)
		if err := nlVerifyDeviceClass(prev.IfbIdx, prev.Minor, wantExist, wantBps); err != nil {
			errs = append(errs, "up: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// limitCompensate 失败统一出口的后半段: 只还原本操作改过的内核方向并读回核验。
// 接口 ifindex 变化时绝不碰新接口(放弃补偿并标为待修复)。
func limitCompensate(hncDir string, prev limitPrevKernel, res *limitNativeResult, keepSecondary bool) {
	if !res.DownTouched && !res.UpTouched {
		res.Compensated = true
		res.Verified = true
		return
	}
	// 只还原本操作真正能够还原的方向; 其余方向不做猜测性写入, 统一在末尾标为待修复。
	restoreDown := res.DownTouched && prev.DownKnown
	restoreUp := res.UpTouched && prev.UpMode == limitUpModeIFB && prev.UpKnown
	if curIdx, cErr := nlResolveIfaceIndexFn(prev.Iface); prev.Iface != "" && (cErr != nil || curIdx != prev.Ifidx) {
		res.PendingRepair = true
		res.CompensateErr = fmt.Sprintf("接口 %s 的 ifindex 已变化(%d → %d), 放弃补偿以免误改新接口", prev.Iface, prev.Ifidx, curIdx)
		return
	}
	if !limitRootLive(hncDir, prev.Iface, prev.Ifidx) {
		res.PendingRepair = true
		res.CompensateErr = "热点根队列归属变化，停止补偿"
		return
	}
	if restoreUp {
		if !limitRootLive(hncDir, "ifb0", prev.IfbIdx) {
			res.PendingRepair = true
			res.CompensateErr = "ifb0 根队列归属变化，停止补偿"
			return
		}
		if idx, err := nlResolveIfaceIndexFn("ifb0"); err != nil || idx != prev.IfbIdx {
			res.PendingRepair = true
			res.CompensateErr = "ifb0 身份已变化，停止补偿"
			return
		}
	}
	if cErr := nlRestoreDeviceClasses(hncDir, prev, restoreDown, restoreUp, keepSecondary); cErr != nil {
		res.CompensateErr = cErr.Error()
		res.PendingRepair = true
		return
	}
	if restoreDown && prev.ChildBps > 0 {
		mid, _ := midFromHTBClassMinor(prev.Minor)
		if err := syncLimitDefaultChild(prev.Ifidx, prev.Minor, mid, prev.ChildBps); err != nil {
			res.PendingRepair = true
			res.CompensateErr = "恢复应用兜底子类失败: " + err.Error()
			return
		}
	}
	res.Compensated = true
	if vErr := nlVerifyRestoredClasses(prev, restoreDown, restoreUp, keepSecondary); vErr != nil {
		res.VerifyErr = vErr.Error()
		res.PendingRepair = true
		return
	}
	res.Verified = true
	// 可还原的方向已还原并核验; 不可还原的方向必须明确标为待修复(可重试), 禁止静默成功。
	switch {
	case res.DownTouched && !prev.DownKnown:
		res.PendingRepair = true
		res.CompensateErr = "下行: 失败前未能读回上一次内核状态, 无法确认已还原, 需重试核验"
	case res.PoliceTouched || (res.UpTouched && prev.UpMode != limitUpModeIFB):
		res.PendingRepair = true
		res.CompensateErr = "上行: police 路径无法读回上一次状态, 需重试核验"
	case res.UpTouched && !prev.UpKnown:
		res.PendingRepair = true
		res.CompensateErr = "上行: 失败前未能读回上一次内核状态, 无法确认已还原, 需重试核验"
	}
}

// 脚本成功后同时核验已提交配置、两方向设备类、上行挂点和旧 police 残留。
func verifyDeviceLimitApplied(dir, mac, down, up string, paths ...scriptLimitPath) (bool, string) {
	iface := readHotspotIfaceName(dir)
	if !useNativeDataplane(dir) {
		return true, "native readback unavailable"
	}
	if iface == "" {
		return false, "热点不可用"
	}
	dm, qos, err := readLimitProfile(dir, mac)
	if err != nil || dm == nil {
		return false, "限速配置不可读"
	}
	if !checkLimitConfig(dm, down, up, true) {
		return false, "限速配置与请求不一致"
	}
	mid := anyToRuleInt(dm["mark_id"])
	ports := activeLimitPorts(dir, iface)
	client, err := ports.client(dir, mac)
	if err != nil || !client.Online {
		return false, "限速客户端已离线或地址归属未确认"
	}
	iface = ports.devicePort(client)
	idx, _ := nlResolveIfaceIndexFn(iface)
	ifb, _ := nlResolveIfaceIndexFn("ifb0")
	police := false
	if len(paths) == 1 && paths[0].mode != "" {
		p := paths[0]
		if p.iface != iface || p.idx != idx || p.ifb != ifb {
			return false, "设备限速接口代次发生变化"
		}
		police = p.mode == "full_police"
	}
	dnBps, e1 := mbpsStrToBytesPerSec(down)
	upBps, e2 := mbpsStrToBytesPerSec(up)
	if e1 != nil || e2 != nil {
		return false, "非法限速值"
	}
	dnBps = scaledDownBps(dnBps, qos.downScale(dir, iface, idx, nil))
	if err := checkLimitQueues(dir, iface, mac, client.IP, mid, idx, ifb, dnBps, upBps, deviceHasSecondaryQdiscOwner(dir, iface, mac, mid, dm), deviceHasUplinkQdiscOwner(dm), police); err != nil {
		return false, err.Error()
	}
	return true, ""
}

func captureClearTarget(dir, mac string) clearTarget {
	t := clearTarget{iface: readHotspotIfaceName(dir)}
	if t.iface == "" {
		return t
	}
	dm, _, err := rulesStore.GetDeviceMap(dir, mac)
	if err != nil {
		return t
	}
	t.mid = anyToRuleInt(dm["mark_id"])
	if t.mid < 1 || t.mid > 99 {
		return t
	}
	ports := activeLimitPorts(dir, t.iface)
	if len(ports.names) > 1 {
		if client, err := ports.client(dir, mac); err == nil && client.Online {
			t.iface = ports.devicePort(client)
		}
	}
	t.idx, _ = nlResolveIfaceIndexFn(t.iface)
	t.ifb, _ = nlResolveIfaceIndexFn("ifb0")
	t.sharedDown = deviceHasSecondaryQdiscOwner(dir, t.iface, mac, t.mid, dm)
	t.sharedUp = deviceHasUplinkQdiscOwner(dm)
	return t
}

// 只识别该设备在当前及历史优先级区间内的 police，忽略其他设备。
func devicePolicePresent(summary string, mid int) bool {
	cid, err := strconv.Atoi(classIDStringForMid(mid))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(summary, "\n") {
		if !strings.Contains(line, "police") {
			continue
		}
		fields := strings.Fields(line)
		for i, token := range fields {
			if (token != "pref" && token != "prio") || i+1 >= len(fields) {
				continue
			}
			prio, err := strconv.Atoi(fields[i+1])
			if err != nil {
				continue
			}
			for _, base := range []int{int(nativeIngressPolicePrioBase), int(legacyNativeIngressPolicePrioBase)} {
				switch prio - base - cid {
				case 0, 5000, 6000, 7000:
					return true
				}
			}
		}
	}
	return false
}

func checkClearedLimit(dir, mac string, t clearTarget, res limitNativeResult) actionResp {
	r := actionResp{OK: true, Status: actionStatusApplied, Detail: "limit cleared", Steps: map[string]string{}}
	if res.OK {
		for k, v := range res.Steps {
			r.Steps[k] = v
		}
	}
	if t.iface == "" || t.mid < 1 || t.mid > 99 {
		if res.OK && res.Detail != "" {
			r.Detail = res.Detail
		}
		return r
	}
	fail := func(step, why string) {
		if r.OK {
			r.Detail = why
		} else {
			r.Detail += "; " + why
		}
		r.OK = false
		r.Status = actionStatusPartial
		r.Error = "partial"
		r.Steps[step] = actionStepFailed
	}
	idx, err := nlResolveIfaceIndexFn(t.iface)
	// 纯脚本设备可能完全没有可读的原生接口。保留脚本下发结果并显式报告未核验。
	if idx <= 0 && t.idx <= 0 && !useNativeDataplane(dir) && readHotspotIfaceName(dir) == t.iface {
		r.Detail = "clear submitted; native readback unavailable"
		r.Steps[limitStepDown], r.Steps[limitStepUp] = actionStepUnknown, actionStepUnknown
		return r
	}
	if err != nil || idx <= 0 || idx != t.idx || !limitPortCurrent(dir, t.iface, t.idx) {
		fail("iface", "热点接口已变化或不可读，需重新核验限速")
		return r
	}
	minor, err := htbClassMinorForMid(t.mid)
	if err != nil {
		fail("mark", "设备队列标识无效")
		return r
	}
	check := func(step string, index int, shared bool) {
		rate, exists, err := nlReadDeviceClassTerms(index, minor, false, !shared)
		switch {
		case err != nil:
			r.Steps[step] = actionStepUnknown
		case shared && (!exists || !limitRateMatch(rate, DefaultHTBRootRateBps)):
			fail(step, step+" 共享队列未恢复默认速率")
		case !shared && exists && !limitRateMatch(rate, DefaultHTBRootRateBps):
			fail(step, fmt.Sprintf("%s 仍残留设备限速 %d B/s", step, rate))
		default:
			r.Steps[step] = actionStepVerified
		}
	}
	check(limitStepDown, idx, t.sharedDown)
	ifb, _ := nlResolveIfaceIndexFn("ifb0")
	switch {
	case ifb != t.ifb:
		fail(limitStepUp, "上行接口已变化，需重新核验")
	case ifb > 0:
		check(limitStepUp, ifb, t.sharedUp)
		// 共享队列仍会影响流量，清限速也要确认本次在线设备的实际分流。
		if t.sharedUp && r.OK && r.Steps[limitStepUp] == actionStepVerified {
			ip, online, err := currentLimitClient(dir, t.iface, mac)
			if err != nil {
				fail(limitStepUp, "上行地址归属不可读: "+err.Error())
			} else if online {
				if err := verifyLimitIFBSources(dir, t.iface, mac, ip, idx, ifb, t.mid); err != nil {
					fail(limitStepUp, "共享队列分类未恢复: "+err.Error())
				}
			}
		}
	default:
		r.Steps[limitStepUp] = actionStepVerified
	}
	if err := checkDevicePolice(dir, t.iface, mac, "", t.mid, 0); err != nil {
		fail(limitStepUp, "入口过滤器无法确认清除: "+err.Error())
	}
	dm, exists, readErr := rulesStore.GetDeviceMap(dir, mac)
	if readErr != nil || (exists && (!checkLimitConfig(dm, "0", "0", false) || numberStringPositive(anyToRuleString(dm["limit_target_up_mbps"])))) {
		fail("config", "设备配置仍有限速或无法读取")
	}
	if r.OK && (r.Steps[limitStepUp] == actionStepUnknown || r.Steps[limitStepDown] == actionStepUnknown) {
		r.Detail = "clear submitted; queue readback unavailable"
		// 原生失败后无读回，不能仅凭脚本退出码宣告成功。
		if !res.OK {
			r.OK = false
			r.Status = actionStatusPartial
			r.Error = "partial"
		}
	}
	return r
}

// 回到操作前的实测速率，仍不代表符合用户设置。仅比较已能测量的类，
// 离线预设、尚未建立的类以及未采样的 police 均不推断为已观测到的差异。
func limitBaselineDrift(prev limitPrevKernel, dm map[string]any) bool {
	if anyToRuleBool(dm["limit_pending_sync"]) {
		return false
	}
	differs := func(field string, actual uint64) bool {
		want, err := mbpsStrToBytesPerSec(anyToRuleString(dm[field]))
		if err != nil {
			return true
		}
		// 早期规则只有正速率，没有显式开关，与恢复规划器保持一致。
		if enabled, present := dm["limit_enabled"]; present && !anyToRuleBool(enabled) || want == 0 {
			want = DefaultHTBRootRateBps
		} else if field == "down_mbps" {
			want = scaledDownBps(want, prev.DownScale)
		}
		return !limitRateMatch(actual, want)
	}
	return prev.DownKnown && prev.DownExisted && differs("down_mbps", prev.DownBps) ||
		prev.UpKnown && prev.UpExisted && differs("up_mbps", prev.UpBps)
}
