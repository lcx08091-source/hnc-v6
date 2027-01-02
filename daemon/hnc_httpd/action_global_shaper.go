package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// 静态基准只由用户修改。保留期望的上行值，实际下发值由仲裁器按能力裁剪。
type shaperEdit struct {
	before        map[string]any
	after         map[string]any
	priorAutorate autorateCheckpoint
	priorRoot     ArbiterSnapshot
	priorVerified bool
}

// 三项在同一次 rules.json 事务中提交。补偿只还原本次修改过且未被其他写者更新的字段。
func (edit *shaperEdit) write(s *server, rollback bool) error {
	err := rulesStore.Mutate(s.hncDir, func(m map[string]any) error {
		for key, value := range edit.after {
			if rollback {
				if m[key] != value {
					return fmt.Errorf("整形配置 %s 已被其他操作修改", key)
				}
				if old, exists := edit.before[key]; exists {
					m[key] = old
				} else {
					delete(m, key)
				}
			} else {
				if old, exists := m[key]; exists {
					edit.before[key] = old
				}
				m[key] = value
			}
		}
		return nil
	})
	if err == nil {
		s.jsonCache.Invalidate(filepath.Join(s.hncDir, "data", "rules.json"))
	}
	return err
}

func globalShaperIface(hncDir string) string {
	if hotspotExplicitlyInactive(hncDir) {
		return ""
	}
	if iface := readHotspotIfaceName(hncDir); iface != "" {
		return iface
	}
	d := readIfaceDetect(hncDir)
	if d.fresh() && isValidHotspotIfaceName(d.Iface) && (d.Iface != "wlan0" || d.Authoritative || d.Wlan0AP) {
		return d.Iface
	}
	return ""
}

func actionGlobalShaperSet(s *server, p map[string]string) actionResp {
	disableAR := false
	if raw := strings.TrimSpace(p["autorate_enabled"]); raw != "" {
		enabled, ok := parseBoolStr(raw)
		if !ok {
			return actionResp{Error: "bad params", Detail: "autorate_enabled must be true/false"}
		}
		if enabled {
			return actionAutorateSet(s, p)
		}
		disableAR = true
	}
	enabled, ok := parseEnabledParam(p)
	if !ok {
		return actionResp{Error: "bad params", Detail: "enabled must be true/false"}
	}
	edit := shaperEdit{before: make(map[string]any), after: map[string]any{"global_shaper_enabled": enabled}}
	var down, up float64
	if enabled {
		if supported, known := tcHTBSupported(s.hncDir); known && !supported {
			return actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "tc_htb=false; 全局整形需要 HTB"}
		}
		for _, suffix := range []string{"down", "up"} {
			rate := strings.TrimSpace(p["rate_"+suffix])
			if rate == "" || isZeroRateStr(rate) {
				rate = "0"
			}
			if err := validateRate(rate); err != nil {
				return actionResp{Error: "bad params", Detail: "rate_" + suffix + ": " + err.Error()}
			}
			edit.after["global_shaper_"+suffix] = rate
			if suffix == "down" {
				down = tcRateStrToMbps(rate)
			} else {
				up = tcRateStrToMbps(rate)
			}
		}
		if down <= 0 && up <= 0 {
			return actionResp{Error: "bad params", Detail: "启用时至少一个方向需要正带宽"}
		}
		if up > 0 && down == 0 && !systemSupportsIFB(s.hncDir) {
			return actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "当前不支持全局上传整形，原限速保持不变", Steps: map[string]string{"down": actionStepSkipped, "up": actionStepUnsupported}}
		}
	}
	iface := globalShaperIface(s.hncDir)
	if enabled && iface == "" {
		return actionResp{Error: "no hotspot iface", Status: actionStatusFailed, Detail: "未确认热点接口，无法应用全局整形"}
	}
	arb := s.shaperArbiter()
	if disableAR && s.autorate != nil {
		s.autorate.bindServer(s)
		edit.priorAutorate = s.autorate.checkpoint()
		if edit.priorAutorate.cfg.Enabled && iface != "" {
			edit.priorRoot = arb.appliedSnapshot()
			if edit.priorRoot.HotspotIface == iface {
				check, err := arb.inspectApplied(iface)
				edit.priorVerified = err == nil && check.Status == actionStatusVerified
			}
		}
	}
	if err := edit.write(s, false); err != nil {
		return actionResp{Error: "rules.json write failed", Status: actionStatusFailed, Detail: err.Error()}
	}
	// 热点已关闭时不触碰曾作为 AP 的接口。静态设置留待下次实际建树时同步。
	if iface == "" {
		arb.ResetForHotspotOff(time.Now())
		if edit.priorAutorate.cfg.Enabled {
			if err := s.autorate.DisableFromStaticShaper(); err != nil {
				return edit.rollback(s, iface, err)
			}
		}
		return actionResp{OK: true, Status: actionStatusPendingSync, Detail: "已保存关闭设置，下次开启热点时同步", Steps: map[string]string{"down": actionStepPending, "up": actionStepPending}}
	}
	if err := arb.SetStaticBaseline(time.Now(), iface, enabled, down, up, true); err != nil {
		return edit.rollback(s, iface, err)
	}
	if edit.priorAutorate.cfg.Enabled {
		if err := s.autorate.DisableFromStaticShaper(); err != nil {
			return edit.rollback(s, iface, err)
		}
	}
	result, err := arb.inspectApplied(iface)
	if err != nil {
		return edit.rollback(s, iface, err)
	}
	return result
}

// 只用下发成功时保存的速率和接口代次。重新仲裁的意图可能尚未越过防抖阈值。
func (a *RootShaperArbiter) appliedSnapshot() ArbiterSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return ArbiterSnapshot{
		ApplyTotal:   a.applyTotal.Load(),
		HotspotIface: a.appliedIface, EffectiveDownKbps: a.appliedDownKbps, EffectiveUpKbps: a.appliedUpKbps,
		rootPrecise: a.appliedPrecise, upDeferred: a.upDeferred, rootScope: a.appliedScope,
		ThermoStage2Active: a.thermoStage2Active, ThermoRecovering: a.thermoRecovering,
		ThermoCapDownMbps: a.thermoCurDown, ThermoCapUpMbps: a.thermoCurUp,
	}
}

func (side rootShaperSide) current(iface string) bool {
	if side.idx <= 0 {
		return false
	}
	idx, err := resolveIfaceIndexForRestore(iface)
	return err == nil && idx == side.idx
}

// 提交前已确认归属的根队列，回滚时仍须来自同一接口代次和所有者。
func (side rootShaperSide) canRestore(dir, iface string) bool {
	return side.idx == 0 || side.current(iface) && (!side.owned || getDPTierHooks().ownedRoot(dir, iface, side.idx))
}

func (scope rootShaperScope) canRestore(dir, iface string) bool {
	if !scope.matchesTopology(getDPTierHooks(), dir, iface) || !scope.up.canRestore(dir, "ifb0") || !scope.down.canRestore(dir, iface) {
		return false
	}
	for _, p := range scope.ports {
		if p.name != iface && !p.down.canRestore(dir, p.name) {
			return false
		}
	}
	return true
}

// 网络读回不占用状态锁，迟到的旧回执不能确认刚刚换代的队列。
func (a *RootShaperArbiter) verifyApplied(iface string, idx int, snap ArbiterSnapshot) (error, bool) {
	confirmed := make(map[string]int)
	err, unavailable := verifyRootShaperReadbackInDir(a.srv.hncDir, iface, idx, snap, confirmed)
	a.mu.Lock()
	if a.applyTotal.Load() == snap.ApplyTotal && iface == a.appliedIface {
		if err != nil {
			clear(confirmed)
		}
		a.appliedScope.portUnverified = err != nil
		a.appliedScope.confirmed = confirmed
	}
	a.mu.Unlock()
	return err, unavailable
}

// 读回时使用仲裁后的目标，核对根带宽和子树保底，不把它当作真实吞吐量。
func (a *RootShaperArbiter) inspectApplied(iface string) (actionResp, error) {
	snap := a.appliedSnapshot()
	r := actionResp{OK: true, Status: actionStatusApplied, Detail: "全局整形已下发，暂时无法核验队列", Steps: map[string]string{"down": actionStepApplied, "up": actionStepApplied}}
	if current := globalShaperIface(a.srv.hncDir); current != iface {
		return r, errors.New("热点接口在执行时已变化")
	}
	idx, e := resolveIfaceIndexForRestore(iface)
	if !snap.rootScope.recorded {
		snap.rootScope = captureShaperScope(a.srv.hncDir, iface, idx, snap.EffectiveDownKbps, snap.EffectiveUpKbps)
	}
	if !snap.rootScope.hasDownRoot() && snap.EffectiveDownKbps <= 0 {
		r.Steps["down"] = actionStepSkipped
	}
	if snap.rootScope.up.idx == 0 && snap.EffectiveUpKbps <= 0 {
		r.Steps["up"] = actionStepSkipped
	}
	if e == nil && idx > 0 {
		mismatch, unavailable := a.verifyApplied(iface, idx, snap)
		if mismatch != nil {
			return r, mismatch
		}
		if !unavailable {
			r.Status = actionStatusVerified
			r.Detail = "已核对全局整形队列"
			for direction, step := range r.Steps {
				if step == actionStepApplied {
					r.Steps[direction] = actionStepVerified
				}
			}
		}
	}
	if snap.upDeferred {
		r.Status = actionStatusPartial
		r.Steps["up"] = actionStepUnsupported
		r.Detail = "仅下行已下发，上行目标已保留，等待上传整形能力恢复"
	}
	if extra := snap.rootScope.detail(); extra != "" {
		if down, up := snap.rootScope.gaps(); len(down)+len(up) > 0 {
			r.Status = actionStatusPartial
			if len(down) > 0 {
				r.Steps["down"] = actionStepPartial
			}
			if len(up) > 0 {
				r.Steps["up"] = actionStepPartial
			}
			r.Detail = extra
			if snap.upDeferred {
				r.Detail += "。上行等待 IFB 能力恢复"
			}
		} else {
			r.Detail += "。" + extra
		}
	}
	return r, nil
}

// 先恢复自动输入和旧静态基准，再决定能否重写队列。接口代次或根归属丢失时只还原意图。
func (edit *shaperEdit) restoreDynamic(a *RootShaperArbiter, iface string, replay bool) error {
	release := a.beginUpdate()
	defer release()
	prior, old := edit.priorAutorate.st, edit.priorRoot
	now := time.Now()
	a.mu.Lock()
	snap := a.setAutorateInputLocked(now, iface, prior.Enabled, prior.CurDownMbps, prior.CurUpMbps)
	if a.thermoStage2Active {
		a.thermoCurDown, a.thermoCurUp = a.computeThermoStage2TargetLocked()
		snap = a.recomputeLocked(now, iface)
	}
	a.mu.Unlock()
	if !replay {
		return nil
	}
	if old.HotspotIface != "" && old.HotspotIface != iface || !old.rootScope.canRestore(a.srv.hncDir, iface) {
		return errors.New("热点接口代次或根归属无法确认，仅恢复原整形配置")
	}
	// 控制目标可能在防抖范围内小幅变化。温控未变化时精确恢复接管前已核实的速率。
	if edit.priorVerified && old.ThermoStage2Active == snap.ThermoStage2Active && old.ThermoRecovering == snap.ThermoRecovering &&
		old.ThermoCapDownMbps == snap.ThermoCapDownMbps && old.ThermoCapUpMbps == snap.ThermoCapUpMbps {
		snap.EffectiveDownKbps, snap.EffectiveUpKbps = old.EffectiveDownKbps, old.EffectiveUpKbps
	}
	return a.applyArbitratedState(snap, true, true)
}

func (edit *shaperEdit) rollback(s *server, iface string, cause error) actionResp {
	r := actionResp{Error: "shaper apply failed", Status: actionStatusFailed, Detail: cause.Error(), Steps: map[string]string{"rollback": actionStepFailed}}
	fail := func(err error) actionResp {
		r.Status = actionStatusPartial
		r.Detail += "。恢复未完成，" + err.Error()
		return r
	}
	arb := s.shaperArbiter()
	err := edit.write(s, true)
	if errors.Is(cause, errHTBIncompleteRollback) {
		err = errors.Join(err, errors.New("原队列未能确认，需重新检查数据面"))
	} else if iface == "" || globalShaperIface(s.hncDir) != iface {
		err = errors.Join(err, errors.New("原热点接口已不可用"))
	}
	if edit.priorAutorate.cfg.Enabled {
		// 取样循环可能已读到临时关闭并进入等待。补偿结束后再唤醒它重建基线。
		if !s.autorate.Config().Enabled {
			defer s.autorate.Poke()
		}
		err = errors.Join(err, s.autorate.restoreAutorateConfig(edit.priorAutorate))
		if err == nil {
			InvalidateDataplaneReconcileNative(s.hncDir, iface)
		}
		err = errors.Join(err, edit.restoreDynamic(arb, iface, err == nil))
	} else if err == nil {
		InvalidateDataplaneReconcileNative(s.hncDir, iface)
		down, up := extractStaticShaperFromRulesMap(edit.before)
		// 关闭动作仅写 enabled，旧速率仍来自磁盘。
		if _, ok := edit.after["global_shaper_down"]; !ok {
			down, up = readStaticShaperDiskBps(s.hncDir)
		}
		err = arb.SetStaticBaseline(time.Now(), iface, down > 0 || up > 0, bpsToMbpsFloat(down), bpsToMbpsFloat(up), true)
	} else {
		arb.Snapshot()
	}
	if err != nil {
		return fail(err)
	}
	if edit.priorAutorate.cfg.Enabled {
		old, now := edit.priorRoot, arb.appliedSnapshot()
		if !edit.priorVerified || old.EffectiveDownKbps != now.EffectiveDownKbps || old.EffectiveUpKbps != now.EffectiveUpKbps ||
			old.rootScope.down.idx != now.rootScope.down.idx || old.rootScope.up.idx != now.rootScope.up.idx ||
			!old.rootScope.matchesTopology(getDPTierHooks(), s.hncDir, iface) {
			r.Steps["rollback"] = actionStepUnknown
			return fail(errors.New("无法核实接管前后的双向队列一致"))
		}
	}
	verified, err := arb.inspectApplied(iface)
	if err != nil {
		return fail(err)
	}
	if verified.Status != actionStatusVerified {
		r.Steps["rollback"] = actionStepUnknown
		return fail(errors.New("原配置已回写，无法确认队列已完整恢复"))
	}
	r.Steps["rollback"] = actionStepVerified
	r.Detail += "。已恢复原整形并核对队列"
	return r
}
