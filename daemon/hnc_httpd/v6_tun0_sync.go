package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// 仅表示 VPN 守卫独立失败，不包括 TC、LAN 等错误。
var errTun0Partial = errors.New("tun0: incomplete synchronization")

// 调用者持有 tc_action.lock。生产入口和独立清理模式共用同一套快照、归属及复核。
func syncTun0GuardDataplane(dir string, snap *V6MultiIfaceSnapshot, lines []string, cleanup bool) (result error) {
	globalV6MultiIface.tun0ApplyMu.Lock()
	defer globalV6MultiIface.tun0ApplyMu.Unlock()
	plan := &snap.Tun0Guard
	active := plan.VPNActive && len(plan.ProtectedSubnets) > 0
	defer func() {
		if result != nil {
			plan.LoopRiskDetected = true
			plan.LoopRiskReasons = append(plan.LoopRiskReasons, "VPN 直连规则未核验，已保留待确认的对象")
		} else if active {
			plan.LoopRiskDetected = false
			var notices []string
			for _, reason := range plan.LoopRiskReasons {
				if strings.Contains(reason, "MTU=") {
					notices = append(notices, reason)
				}
			}
			plan.LoopRiskReasons = notices
		}
	}()
	s, err := loadTun0Claims(dir)
	if err != nil {
		return err
	}
	if !active && !s.saved && !cleanup && globalV6MultiIface.tun0BootCleaned {
		return nil
	}
	globalV6MultiIface.tun0BootCleaned = false
	var targets []string
	if active {
		targets = plan.ProtectedSubnets
	}
	r, routeErr := parseTun0Routes(lines)
	if !plan.IPRulesKnown {
		routeErr = fmt.Errorf("tun0: ip rule unavailable (%s)", plan.IPRulesReason)
	}
	if routeErr != nil {
		if active {
			return routeErr
		}
		if len(s.Rules) == 0 && !cleanup {
			routeErr = nil
		}
	} else if !s.saved {
		for pref, sub := range r.main {
			if pref >= v6Tun0BypassRulePrefBase {
				log.Printf("tun0: no ownership record for priority %d to %s; retaining existing rule", pref, sub)
			}
		}
	}
	if active {
		plan.IPRuleSpecs, err = r.specs(targets, s.Rules)
		if err != nil {
			return err
		}
	}
	// 旧规则或外部链不可认领时，不增加新的策略路由。停用时继续清理独立可确认的对象。
	guardErr := s.syncGuards(dir, *snap)
	if routeErr == nil && (guardErr == nil || !active) && (active || len(s.Rules) > 0) {
		routeErr = s.syncRoutes(&r, targets)
		if routeErr == nil && active {
			plan.IPRuleSpecs, routeErr = r.specs(targets, s.Rules)
		}
	}
	result = errors.Join(guardErr, routeErr, s.forgetIfEmpty())
	globalV6MultiIface.tun0BootCleaned = !active && result == nil
	return result
}

func cleanupTun0Locked(dir string) error {
	var lines []string
	var plan V6Tun0GuardPlan
	if v6ReadLiveIPRulesFn != nil {
		lines, plan.IPRulesReason, plan.IPRulesKnown = v6ReadLiveIPRulesFn()
	}
	return syncTun0GuardDataplane(dir, &V6MultiIfaceSnapshot{Tun0Guard: plan}, lines, true)
}

func markTun0Cleanup(dir string) error {
	return writeFileAtomicWithPerm(filepath.Join(dir, "run", tun0CleanupName), []byte("pending\n"), 0600)
}
func tun0Pending(dir string) bool {
	_, e := os.Lstat(filepath.Join(dir, "run", tun0CleanupName))
	return !os.IsNotExist(e)
}
func finishTun0CleanupLocked(dir string) error {
	if e := cleanupTun0Locked(dir); e != nil {
		return errors.Join(e, markTun0Cleanup(dir))
	}
	if e := os.Remove(filepath.Join(dir, "run", tun0CleanupName)); e != nil && !os.IsNotExist(e) {
		return e
	}
	return nil
}
func cleanupTun0(dir string) error {
	release, e := acquireNativeDataplaneLock(dir, "cleanup_tun0")
	if e != nil {
		return errors.Join(e, markTun0Cleanup(dir))
	}
	defer release()
	return finishTun0CleanupLocked(dir)
}
