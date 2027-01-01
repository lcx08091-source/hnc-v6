package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// 同一更新域名可以同时下载多个 CDN 分片，每个源、目标地址对单独核验。
type leashEndpoint struct{ src, dst string }
type leashGeneration struct {
	sig     dpTierSignature
	ifb     int
	markers [4]os.FileInfo
}

func currentLeashGeneration(dir string) leashGeneration {
	h := getDPTierHooks()
	sig, _ := tierSignature(h, dir, "")
	g := leashGeneration{sig: sig}
	if sig.iface == "" {
		return g
	}
	g.ifb, _ = h.ifaceIndex("ifb0")
	for i, name := range []string{"tc_root_owned_" + sig.iface, "tc_mq_child_" + sig.iface, "tc_ifb_root_ifb0", "tc_leaf_aqm"} {
		g.markers[i], _ = os.Lstat(filepath.Join(dir, "run", name))
	}
	return g
}
func (g leashGeneration) same(b leashGeneration) bool {
	return g.sig.same(b.sig) && g.ifb == b.ifb && (dpTierSignature{files: g.markers}).same(dpTierSignature{files: b.markers})
}

// dpMu 保护上一轮执行证据，mu 只保护可见会话与状态，避免采样和 HTTP 交错写入旧结果。
type leashRuntime struct {
	loaded, dirty, validTargets bool
	generation                  leashGeneration
	receipt                     os.FileInfo
	verifiedAt, retryAt         time.Time
	kbps, requested             int
	retryDelay                  time.Duration
	v4, v6, detail, selection   string
}

func canonicalLeashEndpoint(pair leashEndpoint) (leashEndpoint, bool) {
	src, a := netip.ParseAddr(pair.src)
	dst, b := netip.ParseAddr(pair.dst)
	if a != nil || b != nil || src.Zone() != "" || dst.Zone() != "" {
		return leashEndpoint{}, false
	}
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() || !src.IsGlobalUnicast() || !dst.IsGlobalUnicast() {
		return leashEndpoint{}, false
	}
	return leashEndpoint{src.String(), dst.String()}, true
}

// 同一设备不同域名可能共用一个 CDN 地址。内核只能按实际端点匹配，
// 一次放行仅排除该 MAC 对应的具体客户端地址和服务器地址，不扩大到整个 IP。
type leashDeviceEndpoint struct {
	mac      string
	endpoint leashEndpoint
}

func (e *updateLeashEngine) bypassedLeashEndpoints() map[leashDeviceEndpoint]bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	var bypassed map[leashDeviceEndpoint]bool
	for key, enabled := range e.bypassedSet {
		ss := e.sessions[key]
		if !enabled || ss == nil {
			continue
		}
		for _, pair := range ss.endpoints {
			if id, valid := canonicalLeashEndpoint(pair); valid {
				if bypassed == nil {
					bypassed = map[leashDeviceEndpoint]bool{}
				}
				bypassed[leashDeviceEndpoint{ss.MAC, id}] = true
			}
		}
	}
	return bypassed
}

func (s *UpdateLeashSession) ownsAllEndpoints(live map[string][]string) bool {
	for _, raw := range s.endpoints {
		pair, valid := canonicalLeashEndpoint(raw)
		if !valid || live != nil && !slices.Contains(live[s.MAC], pair.src) {
			return false
		}
	}
	return len(s.endpoints) > 0
}

func (e *updateLeashEngine) leashCandidates(want []UpdateLeashSession, live map[string][]string) ([]UpdateLeashSession, map[string]bool, string) {
	ready := make(map[string]bool, len(want))
	var endpoints []UpdateLeashSession
	blocked := map[string]string{}
	bypassed := e.bypassedLeashEndpoints()
	ambiguous := 0
	reason := ""
	for _, s := range want {
		if _, known := blocked[s.MAC]; !known {
			blocked[s.MAC] = ""
			dm, ok, err := rulesStore.GetDeviceMap(e.srv.hncDir, s.MAC)
			if err != nil {
				blocked[s.MAC] = "设备控制配置无法核验"
			} else if ok {
				mid := anyToRuleInt(dm["mark_id"])
				if subtreeDeviceNeedsMark(e.srv.hncDir, s.MAC, mid, dm) || anyToRuleBool(dm["limit_pending_sync"]) {
					blocked[s.MAC] = "部分设备已由设备限速、弱网或应用队列管理，更新限速未覆盖这些设备"
				}
			}
		}
		if msg := blocked[s.MAC]; msg != "" {
			reason = msg
			continue
		}
		seen := map[leashEndpoint]bool{}
		complete, overlap := true, false
		for _, raw := range s.endpoints {
			pair, valid := canonicalLeashEndpoint(raw)
			if !valid || live != nil && !slices.Contains(live[s.MAC], pair.src) {
				complete = false
				continue
			}
			if bypassed[leashDeviceEndpoint{s.MAC, pair}] {
				complete, overlap = false, true
				continue
			}
			if seen[pair] {
				continue
			}
			seen[pair] = true
			target := s
			target.SrcIP, target.DstIP = pair.src, pair.dst
			endpoints = append(endpoints, target)
		}
		if overlap {
			ambiguous++
		}
		if complete && len(seen) > 0 {
			ready[s.SessionKey] = true
		}
	}
	if ambiguous > 0 {
		if reason != "" {
			reason += "。"
		}
		reason += fmt.Sprintf("%d 个会话与已放行的下载共用同一地址对，无法按域名区分，已保留该地址对的放行状态", ambiguous)
	}
	return endpoints, ready, reason
}

// 真实通道通过 syncTacticalMangle 复核 FORWARD 入口与两端实际规则。
// 注入的测试通道保留分协议独立回执，不让一侧错误丢失。
func (e *updateLeashEngine) applyLeashMarks(v4, v6 string, active bool) error {
	e.mu.Lock()
	hook := e.mangleApplyFn
	prev4, prev6 := e.lastMangleDigestV4, e.lastMangleDigestV6
	e.mu.Unlock()
	if hook == nil {
		if e.srv == nil || !useNativeDataplane(e.srv.hncDir) {
			return errors.New("UpdateLeash: mangle unavailable")
		}
		return syncTacticalMangle(e.srv.hncDir, leashMangleChainName, v4, v6, active, true)
	}
	var err4, err6 error
	if v4 != prev4 {
		err4 = hook(false, v4)
	}
	if v6 != prev6 {
		err6 = hook(true, v6)
	}
	e.mu.Lock()
	if err4 == nil {
		e.lastMangleDigestV4 = v4
	}
	if err6 == nil {
		e.lastMangleDigestV6 = v6
	}
	e.mu.Unlock()
	return errors.Join(err4, err6)
}

func (e *updateLeashEngine) syncLeashTargets(now time.Time, want []UpdateLeashSession, kbps int, wasActive, reload, off bool, live map[string][]string) (map[string]bool, string) {
	r := &e.dp
	if e.srv == nil || e.srv.hncDir == "" {
		return nil, "缺少 HNC 工作目录"
	}
	if err := e.loadLeashReceipt(); err != nil {
		return nil, "更新限速恢复记录不可读，等待重新核验"
	}
	if len(want) == 0 && !wasActive && !r.dirty && r.kbps == 0 {
		return nil, ""
	}
	dir := e.srv.hncDir
	if len(want) > 0 && cleanupRulesSuppressed(dir) {
		r.retryAt = time.Time{}
		r.verifiedAt = time.Time{}
		return nil, "用户刚刚清理了网络规则，更新限速尚未恢复"
	}
	if e.srv.simActive() && e.applyDataplaneFn == nil && e.mangleApplyFn == nil {
		return nil, "模拟环境未执行真实限速"
	}
	targets, verified, reason := e.leashCandidates(want, live)
	v4, v6 := BuildUpdateLeashManglePayloads(targets, nil)
	gen := currentLeashGeneration(dir)
	active := len(targets) > 0
	if !active {
		kbps = 0
	}
	unchanged := !reload && reason == r.selection && len(want) == r.requested && r.generation.same(gen) && kbps == r.kbps && v4 == r.v4 && v6 == r.v6
	if unchanged && !off && now.Before(r.retryAt) && !now.Before(r.verifiedAt) {
		if r.validTargets {
			return verified, r.detail
		}
		return nil, r.detail
	}
	if unchanged && r.detail == "" && !off && now.Sub(r.verifiedAt) >= 0 && now.Sub(r.verifiedAt) < dpTierActiveRecheckInterval {
		return verified, ""
	}
	detail := ""
	if active {
		// 在第一次触碰内核前先留下仅供本模块恢复的凭据，覆盖提交过程中崩溃的窗口。
		if !r.dirty || !e.leashReceiptCurrent() {
			if err := e.saveLeashReceipt(nil, true); err != nil {
				return nil, "更新限速恢复记录不可写，暂未下发"
			}
		}
		if err := e.applyLeashDataplane(kbps); err != nil {
			detail = "更新限速队列未核实"
			// 旧会话的 IP 可能已被另一台设备使用。TC 失败时也应尝试撤销上一次打标。
			if r.dirty {
				if err := e.syncLeashMangleDataplane(nil); err != nil {
					detail += "，旧标记清理待重试"
				}
			}
		} else if err := e.applyLeashMarks(v4, v6, true); err != nil {
			detail = "更新流量标记未核实"
		} else if !gen.same(currentLeashGeneration(dir)) {
			detail = "热点接口已切换，等待重新核验"
		}
	} else if r.dirty || wasActive || r.kbps > 0 {
		if err := e.applyLeashMarks(v4, v6, false); err != nil {
			detail = "旧更新标记清理待重试"
		}
		if err := e.removeLeashDataplane(off); err != nil {
			detail = "更新限速清理未完成，等待重新核验"
		}
	}
	r.requested, r.selection = len(want), reason
	r.validTargets = active && detail == ""
	r.dirty = active || detail != ""
	if detail != "" {
		verified = nil
	} else if reason != "" {
		detail = reason
	} else if len(verified) != len(want) {
		detail = "部分更新连接无法确认设备归属"
	}
	r.kbps, r.generation, r.v4, r.v6, r.detail, r.verifiedAt = kbps, gen, v4, v6, detail, now
	if detail == "" {
		r.retryDelay = 0
		r.retryAt = time.Time{}
	} else {
		if !unchanged {
			r.retryDelay = 0
		}
		r.retryDelay = min(time.Minute, max(2*time.Second, 2*r.retryDelay))
		r.retryAt = now.Add(r.retryDelay)
	}
	return verified, detail
}

func (e *updateLeashEngine) finishLeashStatusLocked(active bool, detail string) {
	e.dpStatus, e.dpError = "idle", detail
	if detail != "" {
		e.dpStatus = "partial"
	} else if active {
		e.dpStatus = "applied"
	}
}

func (e *updateLeashEngine) leashSnapshot(off, summary bool) map[string]any {
	e.mu.Lock()
	cfg, status, detail, configErr := e.cfg, e.dpStatus, e.dpError, e.configError
	sessions := e.sortedSessionsLocked()
	sampleError, pauseError := e.sampleError, e.pauseError
	cnt := e.leashedCount.Load()
	e.mu.Unlock()
	if status == "" {
		status = "idle"
	}
	if off {
		cnt = 0
		if status == "applied" {
			status = "idle"
		}
	}
	applied := 0
	for i := range sessions {
		if off {
			sessions[i].AppliedKbps = 0
			sessions[i].AppliedVerified = false
			sessions[i].OwnerVerified = false
			sessions[i].RateAvailable = false
		}
		if sessions[i].AppliedKbps > 0 && sessions[i].State == leashStateLeashed {
			applied++
		}
	}
	out := map[string]any{"enabled": cfg.Enabled, "grace_mb": cfg.GraceMB, "leash_kbps": cfg.LeashKbps, "leashed_count": cnt, "sessions": sessions, "applied_count": applied, "unapplied_count": max(0, int(cnt)-applied), "dataplane_status": status}
	out["pause_available"] = pauseError == ""
	if pauseError != "" {
		out["pause_error"] = pauseError
	}
	if sampleError != "" {
		out["sample_error"] = sampleError
	}
	out["config_available"] = configErr == ""
	if configErr != "" {
		out["config_error"] = configErr
		out["dataplane_status"] = "partial"
	}
	if detail != "" {
		out["dataplane_error"] = detail
	}
	if summary {
		out["active_sessions"] = len(sessions)
	} else {
		out["ok"] = true
		out["config"] = cfg
		out["grace_bytes"] = uint64(cfg.GraceMB) * 1024 * 1024
	}
	return out
}
