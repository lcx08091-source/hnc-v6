package main

import (
	"encoding/json"
	"errors"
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
	verifiedAt, retryAt         time.Time
	kbps, requested             int
	retryDelay                  time.Duration
	v4, v6, detail              string
}

func (e *updateLeashEngine) leashCandidates(want []UpdateLeashSession) ([]UpdateLeashSession, map[string]bool, string) {
	ready := make(map[string]bool, len(want))
	var endpoints []UpdateLeashSession
	var live map[string][]string
	if len(want) > 0 && e.mangleApplyFn == nil {
		live = e.srv.deviceIPsByMAC()
		if live == nil {
			live = map[string][]string{}
		}
	}
	blocked := map[string]string{}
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
		complete := true
		for _, pair := range s.endpoints {
			src, a := netip.ParseAddr(pair.src)
			dst, b := netip.ParseAddr(pair.dst)
			src, dst = src.Unmap(), dst.Unmap()
			if a != nil || b != nil || src.Zone() != "" || dst.Zone() != "" || src.Is4() != dst.Is4() || !src.IsGlobalUnicast() || !dst.IsGlobalUnicast() {
				complete = false
				continue
			}
			if live != nil && !slices.Contains(live[s.MAC], src.String()) {
				complete = false
				continue
			}
			if seen[pair] {
				continue
			}
			seen[pair] = true
			target := s
			target.SrcIP, target.DstIP = src.String(), dst.String()
			endpoints = append(endpoints, target)
		}
		if complete && len(seen) > 0 {
			ready[s.SessionKey] = true
		}
	}
	return endpoints, ready, reason
}

// 真实通道通过 syncTacticalMangle 复核链、两个入口和两端实际规则。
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

func (e *updateLeashEngine) syncLeashTargets(now time.Time, want []UpdateLeashSession, kbps int, wasActive, reload, off bool) (map[string]bool, string) {
	r := &e.dp
	if e.srv == nil || e.srv.hncDir == "" {
		return nil, "缺少 HNC 工作目录"
	}
	if !r.loaded {
		r.loaded = true
		// 进程重启后只在旧快照显示仍有本组件待清理项时主动检查。
		if b, _, err := readBackupRegular(e.activeRunPath(), 2<<20); err == nil {
			var old struct {
				Leashed []json.RawMessage
				Pending bool `json:"pending_cleanup"`
			}
			if json.Unmarshal(b, &old) == nil {
				r.dirty = len(old.Leashed) > 0 || old.Pending
			}
		}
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
	targets, verified, reason := e.leashCandidates(want)
	v4, v6 := BuildUpdateLeashManglePayloads(targets, nil)
	gen := currentLeashGeneration(dir)
	active := len(targets) > 0
	if !active {
		kbps = 0
	}
	unchanged := !reload && len(want) == r.requested && r.generation.same(gen) && kbps == r.kbps && v4 == r.v4 && v6 == r.v6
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
	r.requested = len(want)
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
	cfg, status, detail := e.cfg, e.dpStatus, e.dpError
	sessions := e.sortedSessionsLocked()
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
		}
		if sessions[i].AppliedKbps > 0 && sessions[i].State == leashStateLeashed {
			applied++
		}
	}
	out := map[string]any{"enabled": cfg.Enabled, "grace_mb": cfg.GraceMB, "leash_kbps": cfg.LeashKbps, "leashed_count": cnt, "sessions": sessions, "applied_count": applied, "dataplane_status": status}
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
