package main

import (
	"maps"
	"strings"
	"time"
)

// 回执只包含规则归属和匹配范围，不向页面复制备注、撤销凭据等无关配置。
type leashCover struct {
	MAC    string `json:"mac"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Owner  string `json:"owner,omitempty"`
	Source string `json:"source,omitempty"`
}

type leashRuleKey struct{ mac, kind, value string }

// 连接规则的提交和后台重同步都经过同一入口。配置已经读回时即使防火墙步骤失败，
// 页面也应保留已保存的暂停及原有的失败回执。读取失败则保留旧集合并标明未知。
func (s *server) syncUpdateLeashBlocks(f connBlockFile, err error) {
	raw, _ := v6Registry.Load(s)
	st, _ := raw.(*v6ServerState)
	if st == nil || st.leash == nil {
		return
	}
	e := st.leash
	e.mu.Lock()
	changed := e.setPauseRulesLocked(f, err)
	e.mu.Unlock()
	if changed {
		e.Wake()
	}
}

func (e *updateLeashEngine) readPauseRules() (connBlockFile, error) {
	if e.srv == nil || e.srv.hncDir == "" {
		return connBlockFile{}, nil
	}
	x, err := e.srv.readConnSources(lastFilterSync(e.srv.hncDir, connSyncFile))
	if err != nil {
		return connBlockFile{}, err
	}
	return x.blocks, nil
}

func (e *updateLeashEngine) setPauseRulesLocked(f connBlockFile, err error) bool {
	if err != nil {
		e.pauseError = "连接封锁配置不可读，暂停状态待核对"
		return false
	}
	e.pauseError = ""
	// 持久化连接规则最多 200 条。应用和类别的临时展开可能有十余万条，
	// 只保留当前会话实际匹配的项，避免每轮同步都在引擎内复制整张表。
	related := make(map[leashRuleKey]bool)
	for _, sess := range e.sessions {
		kind, value, ok := normalizeBlockTarget(sess.DstHost)
		if !ok {
			continue
		}
		eachLeashRuleKey(sess.MAC, kind, value, func(key leashRuleKey) { related[key] = true })
	}
	e.blockRules = make(map[leashRuleKey][]leashCover)
	next := make(map[string]bool)
	for _, it := range f.Items {
		ruleKey := leashRuleKey{it.MAC, it.Kind, it.Value}
		if it.Source != "" && !related[ruleKey] {
			continue
		}
		owner := it.Owner
		if owner == ownerLeash && !isLeashBlock(it) {
			owner = ""
		}
		e.blockRules[ruleKey] = append(e.blockRules[ruleKey], leashCover{it.MAC, it.Kind, it.Value, owner, it.Source})
		if !isLeashBlock(it) || it.MAC == allHotspotMAC || it.MAC == "ff:ff:ff:ff:ff:ff" || isSimMAC(it.MAC) {
			continue
		}
		group := canonicalUpdateHostGroup(it.Value, it.Value)
		key := it.MAC + "|" + group
		next[key] = true
		delete(e.bypassedSet, key)
		sess := e.sessions[key]
		if sess == nil {
			_, vendor := e.matchUpdateTargetLocked(group, "")
			if vendor == "" {
				vendor = "系统大包 OTA"
			}
			now := time.Now()
			sess = &UpdateLeashSession{SessionKey: key, MAC: it.MAC, DstHost: group, VendorLabel: vendor,
				Accounting: "unavailable", FirstSeen: now.Unix(), UpdatedAt: now.Unix(), updatedTime: now}
			e.sessions[key] = sess
		}
		sess.Paused, sess.BypassOnce = true, false
		sess.State, sess.AppliedKbps, sess.AppliedVerified = leashStatePaused, 0, false
	}
	changed := !maps.Equal(next, e.pausedSet)
	for key := range e.pausedSet {
		if next[key] {
			continue
		}
		sess := e.sessions[key]
		if sess == nil || sess.fragments == nil || sess.expired(time.Now(), e.effectiveIdleExpire()) {
			delete(e.sessions, key)
			continue
		}
		sess.Paused = false
		sess.State = leashStateGrace
	}
	e.pausedSet = next
	return changed
}

// DNS 逐标签匹配本设备和全热点规则。IP 只精确匹配。
func eachLeashRuleKey(mac, kind, value string, visit func(leashRuleKey)) {
	for target := value; target != ""; {
		visit(leashRuleKey{mac, kind, target})
		visit(leashRuleKey{allHotspotMAC, kind, target})
		if kind != "domain" {
			break
		}
		_, target, _ = strings.Cut(target, ".")
	}
}

// 本组的暂停由 paused 字段单独显示。其余仍生效的规则保留来源和实际匹配域。
func (e *updateLeashEngine) coveringRulesLocked(mac, kind, value string) []leashCover {
	group := canonicalUpdateHostGroup(value, value)
	out := []leashCover{}
	eachLeashRuleKey(mac, kind, value, func(key leashRuleKey) {
		for _, r := range e.blockRules[key] {
			if r.Owner == ownerLeash && r.Source == "" && r.MAC == mac && canonicalUpdateHostGroup(r.Value, "") == group {
				continue
			}
			out = append(out, r)
		}
	})
	return out
}

func (e *updateLeashEngine) pauseReceipt(resp map[string]any, mac, kind, value string, changed []string, before *UpdateLeashSession) {
	key := mac + "|" + canonicalUpdateHostGroup(value, value)
	e.mu.Lock()
	paused, known := e.pausedSet[key], e.pauseError == ""
	rules := e.coveringRulesLocked(mac, kind, value)
	gone := e.sessions[key] == nil
	e.mu.Unlock()
	// 上次 DNS 集合有可能在配置读取失败时被保留。此时不能宣称已经完全解除。
	if !paused && kind == "domain" {
		dns := e.srv.dnsTK()
		dns.blkMu.RLock()
		current := dns.blk
		dns.blkMu.RUnlock()
		known = known && current != nil && current.match(mac, value) == (len(rules) > 0)
	}
	resp["mac"], resp["session_key"], resp["dst_host"] = mac, key, value
	resp["paused"], resp["pause_changed"] = paused, len(changed) > 0
	resp["changed_targets"] = changed
	resp["coverage_known"], resp["covering_rules"] = known, rules
	if !paused && gone && before != nil && before.Paused && len(changed) > 0 {
		if before.fragments == nil {
			resp["session_end_reason"] = "rule_only"
		} else if before.expired(time.Now(), e.effectiveIdleExpire()) {
			resp["session_end_reason"] = "idle_expired"
		}
	}
}
