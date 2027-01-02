//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// dataplane_restore_finalize.go — HNC-07: 统一的「恢复收尾」实现(Linux / Android)。
//
// 任何路径重建 tc 树之后(原生全量恢复 / 一键修复 / Watchdog 脚本恢复)都必须走这里,
// 把动态带宽仲裁结果重新压回去 —— 脚本只从持久配置恢复静态上限, 温控或自适应更低的上限会在
// 恢复期间丢失。
//
// 步骤(全部在调用方释放原有数据面锁之后执行):
//  1. 确认接口仍有效, 记录 ifindex 是否与恢复开始时不同;
//  2. 作废去重缓存;
//  3. 重算并强制应用 RootShaperArbiter 仲裁值(传播错误);
//  4. 按依赖重放活跃策略(VectorExpress 依赖根速率, 必须排在根速率之后);
//  5. 读回核验 —— 只有「已下发 + 已核验」才算成功。
//
// 绝不调用 tc_manager.sh restore: 避免与 Watchdog 互相触发重复重建或递归。
func finalizeDataplaneRestore(s *server, hncDir, iface string, restoreIfindex int) restoreFinalizeResult {
	res := restoreFinalizeResult{Status: actionStatusFailed}
	hncDir = strings.TrimSpace(hncDir)
	res.Iface = strings.TrimSpace(iface)
	if hncDir == "" {
		res.Detail = "no hnc dir"
		return res
	}
	if res.Iface == "" {
		res.Iface = readHotspotIfaceName(hncDir)
	}
	if res.Iface == "" {
		// 无热点: 不做任何写入, 保留待重试(与旧行为一致)。
		res.Status = actionStatusPendingSync
		res.Retryable = true
		res.Detail = "no active hotspot interface; nothing replayed"
		return res
	}
	// 用 Actor 的 tier hooks 解析 ifindex(与真实下发路径一致, 也便于测试注入)。
	curIdx, iErr := resolveIfaceIndexForRestore(res.Iface)
	if iErr != nil || curIdx <= 0 {
		res.Status = actionStatusPendingSync
		res.Retryable = true
		res.Detail = fmt.Sprintf("接口 %s 当前不可用: %v", res.Iface, iErr)
		return res
	}
	res.Ifindex = curIdx
	if restoreIfindex > 0 && restoreIfindex != curIdx {
		// 接口名相同但 ifindex 变化 = 接口被重建: 仍在「当前」接口上重放并核验,
		// 但绝不沿用恢复开始时的旧 ifindex。
		res.IfindexChanged = true
	}

	// 1) 作废缓存: 恢复期间静态配置可能已覆盖动态仲裁结果。
	InvalidateDataplaneReconcileNative(hncDir, "")

	// 2) 重算并强制应用仲裁值(传播错误)。
	var snap ArbiterSnapshot
	if s != nil {
		var aErr error
		snap, aErr = s.shaperArbiter().ReplayAfterRestoreErr(time.Now(), res.Iface)
		if aErr != nil {
			res.RootErr = aErr.Error()
			res.addErr("root shaper replay: %v", aErr)
		} else {
			res.RootApplied = true
		}
	}
	res.RootActive = snap.EffectiveDownKbps > 0 || snap.EffectiveUpKbps > 0

	// 3) 读回核验根类 1:1: 读回不一致是错误; 读不回来只标记「未核验」, 不等于失败。
	verifyRoot := func() {
		res.RootVerified, res.RootVerifyUnavailable = false, false
		mm, unavail := s.shaperArbiter().verifyApplied(res.Iface, curIdx, snap)
		switch {
		case mm != nil:
			res.RootErr = mm.Error()
			res.addErr("root shaper readback: %v", mm)
		case unavail:
			res.RootVerifyUnavailable = true
		case snap.rootScope.incomplete():
			res.RootVerified = false
		default:
			res.RootVerified = true
		}
	}

	if res.RootApplied {
		verifyRoot()
	}

	// 4) 按依赖重放活跃策略: VectorExpress 依赖根速率, 必须放在根速率之后。
	var expActive bool
	var eErr error
	if res.RootErr != "" {
		eErr = errors.New("根整形未恢复，跳过依赖的特快策略")
	} else {
		expActive, eErr = replayVectorExpressIfActive(s, hncDir)
	}
	res.ExpressActive = expActive
	if eErr != nil {
		if errors.Is(eErr, errExpressDownOnly) {
			res.ExpressDownOnly = true
			res.ExpressApplied = true
		}
		res.ExpressErr = eErr.Error()
		res.addErr("vector express replay: %v", eErr)
	} else {
		res.ExpressApplied = true
		if expActive {
			if _, existed, unavail := nlReadDeviceClassState(curIdx, v6ExpressClassMinor); unavail {
				res.ExpressVerifyUnavailable = true
			} else if !existed {
				res.ExpressErr = fmt.Sprintf("class 1:%x missing", v6ExpressClassMinor)
				res.addErr("vector express readback: %s", res.ExpressErr)
			} else {
				res.ExpressVerified = true
			}
		} else {
			res.ExpressVerified = true
		}
	}

	// 护航重放会写 1:8010 和 1:9999，需要复核重放后的整树保底。
	if res.RootApplied && res.RootErr == "" && expActive {
		verifyRoot()
	}
	if current, err := resolveIfaceIndexForRestore(res.Iface); err != nil || current != curIdx {
		res.IfindexChanged = true
		res.RootVerified, res.ExpressVerified = false, false
		res.addErr("接口 %s 在恢复期间改变", res.Iface)
	}
	// 5) 汇总: 只有全部已下发且已核验才算「已核验」; 读不回来时只算「已下发」。
	switch {
	case len(res.Errors) == 0 && snap.rootScope.incomplete():
		res.OK = true
		res.Status = actionStatusPartial
		res.Detail = snap.rootScope.detail()
		if snap.upDeferred {
			res.Detail += "。上行等待 IFB 能力恢复"
		}
	case len(res.Errors) == 0 && snap.upDeferred:
		res.OK = true
		res.Status = actionStatusPartial
		res.Detail = "仅下行已下发，上行目标已保留，等待上传整形能力恢复"
	case len(res.Errors) == 0 && res.RootVerified && res.ExpressVerified:
		res.OK = true
		res.Status = actionStatusVerified
		res.Detail = "动态带宽仲裁结果已重放并读回核验"
	case len(res.Errors) == 0:
		res.OK = true
		res.Status = actionStatusApplied
		res.Detail = "动态带宽仲裁结果已重放, 但当前无法读回核验"
	case res.RootApplied || res.ExpressApplied:
		res.OK = false
		res.Status = actionStatusPartial
		res.Detail = "恢复收尾未完全生效: " + strings.Join(res.Errors, "; ")
	default:
		res.OK = false
		res.Status = actionStatusFailed
		res.Detail = "恢复收尾失败: " + strings.Join(res.Errors, "; ")
	}
	if res.IfindexChanged {
		res.Detail += fmt.Sprintf(" (接口 ifindex 已变化 %d → %d，以新接口的结果为准)", restoreIfindex, curIdx)
	}
	return res
}

// verifyRootShaperReadback 读回核验根类 1:1 是否等于仲裁结果。
// 返回 (不一致错误, 是否读不回来): 读回不一致必须报错; 读不回来只是无法核验。
// 未启用根整形时不允许残留旧限速(恢复可能把静态上限写回去)。
func verifyRootShaperReadback(iface string, ifidx int, snap ArbiterSnapshot) (error, bool) {
	return verifyRootShaperReadbackInDir(*flagHNCDir, iface, ifidx, snap)
}

func verifyRootShaperReadbackInDir(dir, iface string, ifidx int, snap ArbiterSnapshot, confirmed ...map[string]int) (error, bool) {
	var errs []string
	unavailable := false
	profile := globalShaperProfile{precise: snap.rootPrecise}
	scope := snap.rootScope
	if !scope.recorded {
		scope = captureShaperScope(dir, iface, ifidx, snap.EffectiveDownKbps, snap.EffectiveUpKbps)
	}
	if !scope.hasDownRoot() && scope.up.idx == 0 && snap.EffectiveDownKbps <= 0 && snap.EffectiveUpKbps <= 0 {
		return nil, true
	}
	changed := false
	check := func(dev, name string, side rootShaperSide, idx, kbps int) {
		if side.idx == 0 && kbps <= 0 {
			return
		}
		if idx <= 0 {
			unavailable = true
			return
		}
		if side.idx > 0 && side.idx != idx ||
			side.owned && !getDPTierHooks().ownedRoot(dir, dev, idx) ||
			!side.owned && kbps <= 0 && !shaperResetMarker(dir, dev, idx) {
			// 用户动作不得在接口已被其他模块接手后自动执行第二次写入。
			changed = true
			errs = append(errs, name+" 接口代次或根归属已改变")
			return
		}
		classes, err := nlDumpClassesForRuleFn(idx)
		st, ok := classes["1:1"]
		if err == nil && !ok && kbps > 0 {
			errs = append(errs, name+" 1:1 缺失")
			return
		}
		if err != nil || !ok || st.RateBps == 0 || st.CeilBps == 0 {
			unavailable = true
			return
		}
		want := kbpsToBytesPerSec(kbps)
		if kbps <= 0 {
			if err := verifyHTBTree(dir, -1, idx, classes, 0); err != nil {
				errs = append(errs, fmt.Sprintf("%s %v", name, err))
				return
			}
			want = DefaultHTBRootRateBps
			if st.RateBps < want && !limitRateMatch(st.RateBps, want) || st.CeilBps < want && !limitRateMatch(st.CeilBps, want) {
				errs = append(errs, fmt.Sprintf("%s 1:1 仍残留限速 rate=%d ceil=%d B/s", name, st.RateBps, st.CeilBps))
				return
			}
			// 未启用且原树容量高于复位值时，保留原有的不限速判定。
			if st.RateBps > want || st.CeilBps > want {
				return
			}
		} else if !limitRateMatch(st.RateBps, want) || !limitRateMatch(st.CeilBps, want) {
			errs = append(errs, fmt.Sprintf("%s 1:1 rate=%d ceil=%d want=%d", name, st.RateBps, st.CeilBps, want))
			return
		}
		if kbps > 0 {
			if err := verifyHTBTree(dir, -1, idx, classes, st.CeilBps); err != nil {
				errs = append(errs, fmt.Sprintf("%s %v", name, err))
				return
			}
		}
		if st.Buffer == 0 || st.CBuffer == 0 {
			unavailable = true
		} else if !profile.matchesBurst(st, want) {
			errs = append(errs, fmt.Sprintf("%s 1:1 突发量不匹配，buffer=%d cbuffer=%d 刻度，目标 %d 字节", name, st.Buffer, st.CBuffer, profile.burst(want)))
		} else if len(confirmed) > 0 {
			confirmed[0][dev] = idx
		}
	}
	h := getDPTierHooks()
	if !scope.matchesTopology(h, dir, iface) {
		return errors.Join(errHTBIncompleteRollback, errors.New("读回时 Wi-Fi 下游拓扑已改变")), false
	}
	if len(scope.ports) == 0 {
		check(iface, iface+" 下行", scope.down, ifidx, snap.EffectiveDownKbps)
	} else {
		for _, p := range scope.ports {
			if p.down.idx <= 0 {
				continue
			}
			idx, e := h.ifaceIndex(p.name)
			if e != nil {
				idx = 0
			}
			check(p.name, p.name+" 下行", p.down, idx, p.kbps)
		}
	}
	if !snap.upDeferred && (scope.up.idx != 0 || snap.EffectiveUpKbps > 0) {
		idx, err := resolveIfaceIndexForRestore("ifb0")
		if err != nil {
			idx = 0
		}
		check("ifb0", "ifb0 上行", scope.up, idx, snap.EffectiveUpKbps)
		if snap.EffectiveUpKbps > 0 && idx > 0 {
			ports := scope.ports
			if len(ports) == 0 {
				ports = []shaperPort{{name: iface, idx: ifidx}}
			}
			for _, p := range ports {
				if p.missingUp {
					continue
				}
				if cur, e := h.ifaceIndex(p.name); e != nil || cur != p.idx {
					changed = true
					errs = append(errs, p.name+" 上传入口代次已变化")
				} else if !h.ifbPathReady(p.idx, idx) {
					errs = append(errs, p.name+" 上行未覆盖到当前 ifb0 的全部协议和来源")
				} else if len(confirmed) > 0 && len(scope.ports) == 0 && snap.EffectiveDownKbps == 0 {
					// 仅限上传且提交前未能解析主口时，也要记住核验过的上传入口。
					confirmed[0][p.name] = p.idx
				}
			}
		}
	}
	if len(errs) > 0 {
		err := errors.New(strings.Join(errs, "; "))
		if changed {
			err = errors.Join(errHTBIncompleteRollback, err)
		}
		return err, unavailable
	}
	return nil, unavailable
}

// resolveIfaceIndexForRestore 解析接口 ifindex(走 Actor 的 tier hooks, 与真实下发路径一致)。
func resolveIfaceIndexForRestore(iface string) (int, error) {
	return getDPTierHooks().ifaceIndex(iface)
}
