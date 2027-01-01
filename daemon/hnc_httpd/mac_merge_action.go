// mac_merge_action.go — v5.21 设备合并(随机 MAC 换了之后, 把旧 MAC 的一切搬到新 MAC)
//
//	device_merge          {from_mac, to_mac, force?}   from = 旧 MAC, to = 新 MAC
//	device_merge_dismiss  {from_mac, to_mac}           不再建议这一对
//
// 迁移的按 MAC 存储(全部):
//
//	rules.json 设备规则      限速 / 延迟 / 低延迟(sqm) / 白名单 / 黑名单 —— 经正常动作路径
//	                         (rule_set / delay_set / rule_sqm / device_whitelist_set / bl_add
//	                         → apply_device_rule.sh / tc_manager.sh / iptables_manager.sh /
//	                         whitelist_sync.sh), 所以 tc / iptables 跟着走; 旧 MAC 用
//	                         rule_clear / delay_clear / bl_del … 拆掉, 最后 json_set.sh
//	                         device_remove 删掉旧条目(释放 mark_id)
//	data/device_names.json   手动名称
//	data/device_ident_override.json  设备识别手动纠正
//	data/app_limits.json(+.flat)     按应用限速(之后触发 apply_app_limits.sh)
//	data/app_controls.json   应用时长上限 / 类别封锁
//	data/conn_blocks.json    连接/域名封锁(之后 connblock_sync.sh 重新同步)
//	data/limit_policies.json 流量配额 / 分时段限速(控制器内存 + 文件)
//	data/limit_ctl_state.json 控制器状态: 旧 MAC 的今日/本周期已用量并入新 MAC
//	data/known_devices.json  旧 MAC 已被标记"认识" → 新 MAC 也标记(不再报陌生设备)
//	data/mac_merge_suggestions.json  画像并入新 MAC, 相关建议清掉
//	data/mac_aliases.json    写 old→new, 历史用量读路径据此把旧 MAC 的历史算到新 MAC 上
//
// 原子性(尽力而为): 阶段一先写新 MAC 状态，应用限速整表替换并保留回滚快照，最后写别名表作为提交点。
// 阶段一任何一步失败 → 逆序回滚已做的步骤(文件恢复快照, 规则用反向动作撤销),
// 提交后阶段二再逐项拆掉旧 MAC 的剩余状态; 这一阶段的失败只记
// 警告(新 MAC 已完整生效, 旧 MAC 残留的规则无害, 可在设备卡上手动清)。
//
// 冲突: to_mac 已有与旧 MAC 不同的同类设置(限速值不同、延迟不同、名称不同、识别
// 纠正不同、配额/时段不同、同一应用的限速/时长上限不同)时拒绝(error=conflict,
// HTTP 409), 除非 force=true。force 时【以旧 MAC 的设置为准】—— 那是用户花时间
// 配出来的; 旧 MAC 没设置的项保留新 MAC 自己的(集合类如封锁项、类别封锁取并集)。
// 黑名单/白名单/低延迟这类开关只会"加", 不构成冲突。
//
// 拒绝: 任一方是模拟设备(02:5e:00)、两者相同、MAC 非法、受保护 MAC(本机热点
// 网卡/广播); 旧 MAC 有限速/延迟/低延迟而新 MAC 不在线(这些下发需要在线 IP)。
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/alert"
)

const (
	macMergeAuditTID        = "macmerge"
	macMergeArchivesRelPath = "data/mac_merge_archives.json"
	macMergeArchiveMax      = 64 // 未绑定的旧归档。有效绑定另受别名数和文件字节上限约束。
	macMergeArchiveTTL      = int64(90 * 86400)
)

// macArchiveMu 串行化 mac_merge_archives.json 的读改写。
// 严格锁序: rmacReconcileMu -> s.actionMu -> 子模块锁 -> macArchiveMu -> rmacMu -> macMergeMu -> macAliasMu。
var macArchiveMu sync.Mutex

// mergeOps 把"系统副作用"抽出来(规则动作 / 离线规则写回 / 同步脚本), 测试注入假的实现。
type mergeOps interface {
	// rule 走正常动作路径: rule_set / rule_clear / bl_add / bl_del / delay_set /
	// delay_clear / rule_sqm / device_whitelist_set / rules_device_remove
	rule(action string, p map[string]string) actionResp
	// persistOfflineRule 当目标设备离线无 IP 时, 直接经 rulesStore 将完整规则状态写回 rules.json
	persistOfflineRule(mac string, r ruleState) error
	// syncConnBlocks 重新展开 conn_blocks(含 app_controls 派生项)并跑同步脚本; 调用方持 connBlockMu
	syncConnBlocks() error
	// syncAppLimits 让 apply_app_limits.sh 按新 app_limits 重新下发
	syncAppLimits() error
}

type realMergeOps struct{ s *server }

func (o realMergeOps) rule(action string, p map[string]string) actionResp {
	h := o.s.hncDir
	var r actionResp
	switch action {
	case "rule_set":
		r = actionRuleSet(h, p)
	case "rule_clear":
		r = actionRuleClear(h, p)
	case "bl_add":
		r = actionBLAdd(h, p)
	case "bl_del":
		r = actionBLDel(h, p)
	case "delay_set":
		r = actionDelaySet(h, p)
	case "delay_clear":
		r = actionDelayClear(h, p)
	case "rule_sqm":
		r = actionDeviceSQMSet(h, p)
	case "device_whitelist_set":
		r = actionDeviceWhitelistSet(h, p)
	case "app_qos_set":
		r = actionAppQosSet(h, p)
	case "rules_device_remove":
		rc, out := runBin(h, "json_set.sh", "device_remove", p["mac"])
		r = actionResp{OK: rc == 0, Detail: strings.TrimSpace(out)}
		if rc != 0 {
			r.Error = "write failed"
		}
	default:
		r = actionResp{OK: false, Error: "unknown action"}
	}
	auditLog(h, macMergeAuditTID, action, p, map[bool]string{true: "ok", false: "error"}[r.OK], r.Error+" "+r.Status)
	return r
}

// 离线恢复整条设备配置只提交一次。分配失败不能单独留下黑名单、白名单或半条限速。
func (o realMergeOps) persistOfflineRule(mac string, r ruleState) error {
	h := o.s.hncDir
	if !validMAC(mac) || isProtectedMAC(h, mac) || isSimMAC(mac) {
		return errors.New("离线恢复 MAC 无效")
	}
	err := rulesStore.Mutate(h, func(root map[string]any) error {
		if _, _, err := inspectDeviceSlots(root, mac); err != nil {
			return err
		}
		updateUniqueMACArrayLocked(root, "blacklist", mac, r.bl)
		updateUniqueMACArrayLocked(root, "whitelist", mac, r.wl)
		if !r.exists && !r.limit && !r.delay && !r.sqm && !r.wl && !r.appQos {
			devs, _ := root["devices"].(map[string]any)
			for key := range devs {
				if strings.EqualFold(key, mac) {
					delete(devs, key)
				}
			}
			return nil
		}
		if r.limit || r.delay || r.sqm || r.appQos {
			if _, err := allocMarkIDFromRootLocked(h, root, mac); err != nil {
				return err
			}
		}
		d, _ := getOrEnsureDeviceEntryLocked(root, mac, true)
		delete(d, "ip")
		d["last_seen_persist"] = time.Now().Unix()
		d["whitelist"], d["sqm_enabled"], d["app_qos"] = r.wl, r.sqm, r.appQos
		d["limit_enabled"] = r.limit
		if !r.limit {
			r.down, r.up = 0, 0
		}
		d["down_mbps"], d["up_mbps"] = float64(r.down)/1000, float64(r.up)/1000
		limitWrite{enabled: r.limit, pending: r.limit}.setSchedule(d, false)
		d["delay_enabled"] = r.delay
		if !r.delay {
			r.delayMs, r.jitterMs, r.loss = 0, 0, "0"
		}
		if r.loss == "" {
			r.loss = "0"
		}
		tgt, err := parseDelayTarget(strconv.Itoa(r.delayMs), strconv.Itoa(r.jitterMs), r.loss)
		if err != nil {
			return err
		}
		d["delay_ms"], d["jitter_ms"], d["loss_pct"] = tgt.delay, tgt.jitter, tgt.loss
		return nil
	})
	if err != nil {
		return err
	}
	if r.appQos {
		if err := triggerAppLimitApply(h); err != nil {
			return err
		}
	}
	auditLog(h, macMergeAuditTID, "persist_offline_rule", map[string]string{"mac": mac}, "ok", "")
	return nil
}

func (o realMergeOps) syncConnBlocks() error {
	_, err := o.s.connBlockSyncLocked(true)
	if err != nil {
		return errors.New("connblock_sync: 连接或派生封锁未核实")
	}
	return nil
}

func (o realMergeOps) syncAppLimits() error { return triggerAppLimitApply(o.s.hncDir) }

// macMergeOpsFor / macMergeFailStep: 测试钩子(注入假副作用 / 在某一步注入失败)
var macMergeOpsFor = func(s *server) mergeOps { return realMergeOps{s} }
var macMergeFailStep string

// ─── rules.json 视图 ────────────────────────────────────────────────────

type ruleState struct {
	exists   bool
	limit    bool // limit_enabled 且有正速率
	down, up int  // kbit
	delay    bool
	delayMs  int
	jitterMs int
	loss     string
	sqm      bool
	wl       bool
	bl       bool
	appQos   bool // v5.32 T1: 按应用分优先级(此前合并会丢)
}

func (r ruleState) delayEq(o ruleState) bool {
	return r.delayMs == o.delayMs && r.jitterMs == o.jitterMs && r.loss == o.loss
}

func truthy(v interface{}) bool {
	b, ok := v.(bool)
	return (ok && b) || asString(v) == "true"
}

func readRuleStates(hncDir string) (map[string]ruleState, error) {
	root, err := readControlRules(hncDir, nil)
	if os.IsNotExist(err) {
		return map[string]ruleState{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]ruleState{}
	devs, _ := root["devices"].(map[string]interface{})
	for mac, raw := range devs {
		d, _ := raw.(map[string]interface{})
		if d == nil {
			continue
		}
		r := ruleState{exists: true}
		if anyToRuleBool(d["limit_enabled"]) || legacyDeviceLimit(d) {
			for _, k := range []string{"down_mbps", "up_mbps", "limit_target_up_mbps"} {
				if _, ok := storedLimitRate(d[k]); !ok {
					return nil, fmt.Errorf("invalid %s for %s", k, mac)
				}
			}
			r.down, r.up = mbpsToKbit(numOf(d["down_mbps"])), mbpsToKbit(numOf(d["up_mbps"]))
			if target := mbpsToKbit(numOf(d["limit_target_up_mbps"])); target > 0 {
				if r.up != 0 || r.down == 0 {
					return nil, fmt.Errorf("invalid upload target for %s", mac)
				}
				r.up = target
			}
			r.limit = r.down > 0 || r.up > 0
		}
		tgt, err := savedDelayTarget(d)
		if err != nil {
			return nil, fmt.Errorf("delay for %s: %w", mac, err)
		}
		r.delay, r.delayMs, r.jitterMs, r.loss = tgt.active(), tgt.delay, tgt.jitter, tgt.lossString()
		r.sqm, r.wl = anyToRuleBool(d["sqm_enabled"]), truthy(d["whitelist"])
		r.appQos = anyToRuleBool(d["app_qos"])
		out[strings.ToLower(mac)] = r
	}
	bl, _ := root["blacklist"].([]interface{})
	for _, v := range bl {
		m := strings.ToLower(strings.TrimSpace(asString(v)))
		if m == "" {
			continue
		}
		r := out[m]
		r.bl = true
		out[m] = r
	}
	return out, nil
}

func withBase(r ruleState, b limitRule) ruleState {
	r.down, r.up, r.bl = b.DownKbit, b.UpKbit, b.Blocked
	r.limit = r.down > 0 || r.up > 0
	return r
}

// ─── 事务 ──────────────────────────────────────────────────────────────

type mergeResult struct {
	Migrated  []string
	Warnings  []string
	Conflicts []string
}

type mergeErr struct {
	code   string // actionResp.Error
	detail string
}

func (e *mergeErr) Error() string { return e.code + ": " + e.detail }

// ─── 动作入口 ──────────────────────────────────────────────────────────

func actionDeviceMerge(s *server, p map[string]string) actionResp {
	from, to := normalizeMAC(p["from_mac"]), normalizeMAC(p["to_mac"])
	if from == "" || to == "" {
		return actionResp{OK: false, Error: "bad params", Detail: "from_mac / to_mac 必须是 aa:bb:cc:dd:ee:ff"}
	}
	if from == to {
		return actionResp{OK: false, Error: "bad params", Detail: "from_mac 与 to_mac 相同"}
	}
	if isSimMACPrefix(from) || isSimMACPrefix(to) {
		return actionResp{OK: false, Error: "bad params", Detail: "模拟设备(02:5e:00)不能参与合并"}
	}
	if isProtectedMAC(s.hncDir, from) || isProtectedMAC(s.hncDir, to) {
		return actionResp{OK: false, Error: "protected mac", Detail: "cannot merge host/broadcast/null mac"}
	}
	force := false
	switch strings.ToLower(strings.TrimSpace(p["force"])) {
	case "", "false", "0":
	case "true", "1":
		force = true
	default:
		return actionResp{OK: false, Error: "bad params", Detail: "force must be true/false"}
	}
	res, err := s.deviceMerge(from, to, force, time.Now())
	if err != nil {
		var me *mergeErr
		var warnings []string
		if res != nil {
			warnings = res.Warnings
		}
		if errors.As(err, &me) {
			return mergeFailed(me.code, me.detail, warnings)
		}
		return mergeFailed("merge failed", err.Error(), warnings)
	}
	detail := "已合并 " + from + " → " + to + "; 迁移: " + strings.Join(res.Migrated, ",")
	if len(res.Warnings) > 0 {
		detail += "。仍有步骤待核验 " + strings.Join(res.Warnings, " | ")
	}
	return mergeCommitted(detail, res.Warnings)
}

func actionDeviceMergeDismiss(s *server, p map[string]string) actionResp {
	from, to := normalizeMAC(p["from_mac"]), normalizeMAC(p["to_mac"])
	if from == "" || to == "" || from == to {
		return actionResp{OK: false, Error: "bad params", Detail: "from_mac / to_mac 非法"}
	}
	macMergeMu.Lock()
	defer macMergeMu.Unlock()
	f := loadMacMergeFile(s.hncDir)
	f.Dismissed[macMergeDismissKey(to, from)] = time.Now().Unix()
	if cs, ok := f.Suggestions[to]; ok {
		kept := cs[:0]
		for _, c := range cs {
			if c.OldMAC != from {
				kept = append(kept, c)
			}
		}
		if len(kept) == 0 {
			delete(f.Suggestions, to)
		} else {
			f.Suggestions[to] = kept
		}
	}
	if err := saveMacMergeFile(s.hncDir, f); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	return actionResp{OK: true, Detail: "不再建议 " + from + " → " + to}
}

// deviceMerge 调用方持 s.actionMu(经 dispatchAction 或 rmacReconcile)。
func (s *server) deviceMerge(from, to string, force bool, now time.Time) (*mergeResult, error) {
	h := s.hncDir
	tx := mergeTransaction{dir: h, ops: macMergeOpsFor(s), migrated: make(map[string]bool)}
	aliases, history, err := checkMergeBinding(h, from, to, now.Unix())
	if err != nil {
		return nil, err
	}
	states, err := readRuleStates(h)
	if err != nil {
		return nil, &mergeErr{"read failed", err.Error()}
	}
	source, target := s.mergeEndpoint(from, states[from]), s.mergeEndpoint(to, states[to])
	in, err := s.mergeConfigSnapshot()
	if err != nil {
		return nil, &mergeErr{"read failed", err.Error()}
	}
	if c := s.limitCtl; c != nil {
		c.mu.Lock()
		source.policy = clonePolicy(c.policies[from])
		target.policy = clonePolicy(c.policies[to])
		c.mu.Unlock()
	}
	apps, err := readRestoreAppLimits(h)
	if err != nil {
		return nil, &mergeErr{"read failed", err.Error()}
	}
	rules := planMergeRules(source.manual, target.observed)
	conflicts, err := in.mergeConflicts(h, source, target, apps, rules, now.Unix())
	if err != nil {
		return nil, &mergeErr{"read failed", err.Error()}
	}

	// force 只解决可覆盖的设置差异，不能授权落地无法恢复的队列组合。
	res := &mergeResult{}
	mergedApps := mergedAppLimits(apps, from, to, force)
	if err := checkMergeQueues(mergedApps, states, from, to, ruleState{}, rules.queues()); err != nil {
		return res, &mergeErr{"conflict", err.Error()}
	}
	res.Conflicts = conflicts
	if len(conflicts) > 0 && !force {
		return res, &mergeErr{"conflict", "新 MAC 已有不同的设置: " + strings.Join(conflicts, "、") +
			"; 确认以旧设备的设置为准请带 force=true"}
	}
	// 限速/延迟/低延迟需要新 MAC 在线(./bin/apply_device_rule.sh 要它的 IP)。
	if rules.needsOnline() && lookupCurrentDeviceIP(h, to) == "" {
		return res, &mergeErr{"device offline", "新 MAC 当前不在线: 限速/延迟/低延迟需要设备在线才能下发, 请等它连上热点后再合并"}
	}

	a := s.buildMergeArchiveBeforeCommit(source, target, &in, apps, now)
	a.resume, err = s.mergeLedgerApplied(findArchiveInSlice(history.Archives, from, to), from, to, false, now.Unix())
	if err != nil {
		return nil, err
	}
	if !a.resume {
		if err := history.previewMerge(a, aliases); err != nil {
			return nil, &mergeErr{"conflict", err.Error()}
		}
	}

	// 阶段一先保存目标和归档。只有别名提交成功，才允许清理来源。
	tx.stageRules(to, source.observed, rules)
	tx.stageIdentity(&in, a, force)
	if len(a.FromSnap.AppLimits) > 0 {
		tx.stageAppLimits(apps, mergedApps)
	}
	tx.stageFilters(&in.src, a, force)
	if source.policy != nil && s.limitCtl != nil {
		tx.stagePolicy(s.limitCtl, to, source.policy, force)
	}
	tx.stageEncdns(s, &in, a, force, now)
	tx.stageArchiveAndAlias(s, a, now)
	if err := tx.commit(from, to); err != nil {
		res.Warnings = tx.warnings
		return res, err
	}

	// 阶段二的失败只记警告，不再撤回别名。
	tx.clearSourceRules(from, source.observed)
	tx.clearSourceConfig(s, &in, a, now)
	if a.FromSnap.KnownMarkedAt > 0 {
		if err := alert.MarkKnown(alert.NewConfig(h), to); err != nil {
			tx.warn("已知设备标记未迁移，待核对")
		} else {
			tx.migrated["known_devices"] = true
		}
	}
	if err := s.macMergeAfterMerge(from, to); err != nil {
		tx.warn("mac_merge_suggestions: %v", err)
	} else {
		tx.migrated["mac_merge_suggestions"] = true
	}
	invalidateMergeUsage()
	res.Warnings = tx.warnings
	for k := range tx.migrated {
		res.Migrated = append(res.Migrated, k)
	}
	sort.Strings(res.Migrated)
	auditLog(h, macMergeAuditTID, "device_merge_commit", map[string]string{
		"from_mac": from, "to_mac": to, "force": strconv.FormatBool(force),
		"migrated": strings.Join(res.Migrated, ","), "conflicts": strings.Join(res.Conflicts, ","),
	}, map[bool]string{true: "ok", false: "partial"}[len(res.Warnings) == 0], strings.Join(res.Warnings, " | "))
	return res, nil
}

func invalidateMergeUsage() {
	usageCache.mu.Lock()
	usageCache.out = nil
	usageCache.mu.Unlock()
}

// 在 actionMu 内拦截重复合并。旧设备的原规则和名称已清理，不能用空快照覆盖原归档。
func checkMergeBinding(h, from, to string, now int64) (map[string]string, *macMergeArchiveFile, error) {
	if !canMigrateMACs(h, from, to) {
		return nil, nil, &mergeErr{"bad params", "不允许合并这两台设备"}
	}
	aliases, _, err := checkedAliases(h, now)
	if err != nil {
		return nil, nil, &mergeErr{"read failed", err.Error()}
	}
	history, err := checkedArchives(h, now)
	if err != nil {
		return nil, nil, &mergeErr{"read failed", err.Error()}
	}
	if aliases[to] != "" {
		return nil, nil, &mergeErr{"conflict", "目标设备已经合并，请先拆分原绑定"}
	}
	if raw, ok := aliases[from]; ok {
		return nil, nil, &mergeErr{"conflict", fmt.Sprintf("旧设备 %s 已处于合并状态(指向 %s)，请勿重复合并；如需调整请先无损拆分", from, resolveMACAlias(aliases, raw))}
	}
	if len(aliases) >= macAliasesMax {
		return nil, nil, &mergeErr{"conflict", "设备别名已满，请先拆分不再使用的绑定"}
	}
	return aliases, history, nil
}

// 迁移和冲突检查用手动基线，实际下发、清理和回滚则要对照正在执行的规则。
type mergeEndpoint struct {
	mac              string
	observed, manual ruleState
	policy           *devicePolicy
}

func (s *server) mergeEndpoint(mac string, observed ruleState) mergeEndpoint {
	e := mergeEndpoint{mac: mac, observed: observed, manual: observed}
	// 控制器可能正在节流或封锁，rules.json 是覆盖后的值。只有采纳过的基线才代表手动设置。
	if c := s.limitCtl; c != nil {
		c.mu.Lock()
		if st := c.st.Devices[mac]; st != nil && st.Adopted {
			e.manual = withBase(observed, st.Base)
		}
		c.mu.Unlock()
	}
	return e
}

func (in *mergeConfigInputs) mergeConflicts(h string, source, target mergeEndpoint, apps AppLimitFile, rules mergeRulePlan, now int64) ([]string, error) {
	from, to := source.mac, target.mac
	names, idents := in.names, in.idents
	oldWant, newBase := source.manual, target.manual
	oldPol, newPol := source.policy, target.policy
	var conflicts []string
	if old, new := in.enc.Devices[from], in.enc.Devices[to]; old != "" && new != "" && old != new {
		conflicts = append(conflicts, "加密 DNS 设备策略")
	}
	macMergeMu.Lock()
	mfPre := loadMacMergeFile(h)
	apartLocked := isMacMutexApart(mfPre, from, to, now)
	macMergeMu.Unlock()
	if mfPre.readErr != nil {
		return nil, mfPre.readErr
	}
	if apartLocked {
		conflicts = append(conflicts, "双端曾同时在线产生真实流量(互斥锁保护中)")
	}
	if oldWant.limit && newBase.limit && (oldWant.down != newBase.down || oldWant.up != newBase.up) {
		conflicts = append(conflicts, "限速")
	}
	if oldWant.delay && newBase.delay && !oldWant.delayEq(newBase) {
		conflicts = append(conflicts, "延迟")
	}
	// v5.32 审查修复: 按应用分优先级与延迟模拟互斥(都占设备的下行叶子队列; app_qos_set /
	// delay_set 在另一项开着时都拒绝)。旧设备开着一项、新 MAC 开着另一项, 照搬过去会被
	// 动作拒绝、整个合并回滚 —— 先报冲突; force 时以旧设备为准, 先关掉新 MAC 那一项。
	if rules.clearQoS || rules.clearDelay {
		conflicts = append(conflicts, "按应用分优先级 / 延迟模拟(两者互斥)")
	}
	if names[from] != "" && names[to] != "" && names[from] != names[to] {
		conflicts = append(conflicts, "名称")
	}
	if ov, nv := idents[from], idents[to]; ov != nil && nv != nil && !identEq(ov, nv) {
		conflicts = append(conflicts, "设备识别纠正")
	}
	if oldPol != nil && newPol != nil {
		if oldPol.Quota != nil && newPol.Quota != nil && !reflect.DeepEqual(oldPol.Quota, newPol.Quota) {
			conflicts = append(conflicts, "流量配额")
		}
		if len(oldPol.Schedule) > 0 && len(newPol.Schedule) > 0 && !reflect.DeepEqual(oldPol.Schedule, newPol.Schedule) {
			conflicts = append(conflicts, "分时段限速")
		}
	}
	for _, o := range apps.Items {
		if o.MAC != from {
			continue
		}
		for _, n := range apps.Items {
			if n.MAC == to && n.AppID == o.AppID && n.DownMbps != o.DownMbps {
				conflicts = append(conflicts, "应用限速("+o.AppID+")")
			}
		}
	}
	for _, o := range in.src.apps.TimeLimits {
		if o.MAC != from {
			continue
		}
		for _, n := range in.src.apps.TimeLimits {
			if n.MAC == to && n.AppID == o.AppID && n.Minutes != o.Minutes {
				conflicts = append(conflicts, "应用时长上限("+o.AppID+")")
			}
		}
	}
	return conflicts, nil
}

func clonePolicy(p *devicePolicy) *devicePolicy {
	if p == nil {
		return nil
	}
	cp := &devicePolicy{}
	if p.Quota != nil {
		q := *p.Quota
		cp.Quota = &q
	}
	for _, w := range p.Schedule {
		w.Days = append([]int(nil), w.Days...)
		cp.Schedule = append(cp.Schedule, w)
	}
	return cp
}

func identEq(a, b map[string]interface{}) bool {
	for _, k := range []string{"type", "os", "os_ver", "brand", "model"} {
		if asString(a[k]) != asString(b[k]) {
			return false
		}
	}
	return true
}

func hasAppLimitFor(f AppLimitFile, mac string) bool {
	for _, it := range f.Items {
		if it.MAC == mac {
			return true
		}
	}
	return false
}

func hasAppCtlFor(f appControlsFile, mac string) bool {
	for _, l := range f.TimeLimits {
		if l.MAC == mac {
			return true
		}
	}
	for _, c := range f.CategoryBlocks {
		if c.MAC == mac {
			return true
		}
	}
	return false
}

func hasConnBlockFor(f connBlockFile, mac string) bool {
	for _, it := range f.Items {
		if it.MAC == mac {
			return true
		}
	}
	return false
}

// 多次转入和原地址重连都可能追加月内凭据。只合并完整转入的分段，不能改原快照。
func combinedMonthEvidence(prior *monthEvidence, source usageAcc, tr macUsageTransfer) *monthEvidence {
	out := &monthEvidence{}
	if prior != nil {
		out.Segments = slices.Clone(prior.Segments)
	}
	if tr.MonthBytes != source.MonthBytes || tr.MonthRx != source.MonthRx || tr.MonthTx != source.MonthTx {
		return out
	}
	for _, e := range []*monthEvidence{source.ImportedMonth, source.Evidence} {
		if e != nil {
			out.Segments = append(out.Segments, e.Segments...)
		}
	}
	if len(out.Segments) <= maxMonthSegments {
		return out
	}
	// 多次合并仍沿用每月分段上限。同一天内取最早起点，换区时不会多计。
	rows := out.Segments
	sort.Slice(rows, func(i, j int) bool { return rows[i].First < rows[j].First })
	out.Segments = rows[:0]
	var day int64
	for _, row := range rows {
		start := localDayStart(time.Unix(row.First, 0)).Unix()
		if n := len(out.Segments); n > 0 && start == day {
			out.Segments[n-1].Last = max(out.Segments[n-1].Last, row.Last)
			out.Segments[n-1].RX += row.RX
			out.Segments[n-1].TX += row.TX
		} else {
			out.Segments = append(out.Segments, row)
			day = start
		}
	}
	if len(out.Segments) > maxMonthSegments {
		out.Segments = out.Segments[len(out.Segments)-maxMonthSegments:]
	}
	return out
}

// mergeCtlUsageWithTransfer 把旧 MAC 的当日/当周期已用量并入新 MAC(同一周期才加), 告警去重标记沿用。
func mergeCtlUsageWithTransfer(dst, src *ctlDevState) macUsageTransfer {
	tr := addCtlUsage(dst, src)
	if tr.MonthKey != "" {
		// 转入与后续采样分开保存。即使没有分段，非空指针也标明此笔还在累计内，直到自然换月。
		tr.MonthTracked = true
		dst.Usage.ImportedMonth = combinedMonthEvidence(dst.Usage.ImportedMonth, src.Usage, tr)
	}
	return tr
}

func addCtlUsage(dst, src *ctlDevState) macUsageTransfer {
	var tr macUsageTransfer
	if dst == nil || src == nil {
		return tr
	}
	u, o := &dst.Usage, src.Usage
	// 老账本可能接近 uint64 上限。只撤销实际转入的部分，不允许绕回零。
	add := func(v *uint64, n uint64) uint64 {
		n = min(n, ^uint64(0)-*v)
		*v += n
		return n
	}
	if o.DayKey != "" {
		if u.DayKey == "" {
			u.DayKey = o.DayKey
		}
		if u.DayKey == o.DayKey && o.DayBytes > 0 {
			tr.DayBytes = add(&u.DayBytes, o.DayBytes)
			u.DayWindow = u.DayWindow.merged(o.DayWindow, rxTxPair{RX: u.DayBytes - tr.DayBytes}, rxTxPair{RX: tr.DayBytes})
			tr.DayKey = o.DayKey
		}
	}
	if o.MonthKey != "" {
		if u.MonthKey == "" {
			u.MonthKey = o.MonthKey
		}
		if u.MonthKey == o.MonthKey && (o.MonthBytes > 0 || o.MonthRx > 0 || o.MonthTx > 0) {
			tr.MonthBytes = add(&u.MonthBytes, o.MonthBytes)
			tr.MonthRx = add(&u.MonthRx, o.MonthRx)
			tr.MonthTx = add(&u.MonthTx, o.MonthTx)
			u.MonthWindow = u.MonthWindow.merged(o.MonthWindow, rxTxPair{u.MonthRx - tr.MonthRx, u.MonthTx - tr.MonthTx}, rxTxPair{tr.MonthRx, tr.MonthTx})
			tr.MonthKey = o.MonthKey
		}
	}
	if dst.AlertedDay == "" && src.AlertedDay != "" {
		dst.AlertedDay = src.AlertedDay
		tr.InheritedDay = true
		tr.AlertedDay = src.AlertedDay
	}
	if dst.AlertedMonth == "" && src.AlertedMonth != "" {
		dst.AlertedMonth = src.AlertedMonth
		tr.InheritedMonth = true
		tr.AlertedMonth = src.AlertedMonth
	}
	return tr
}

func revertCtlUsageTransfer(dst *ctlDevState, tr macUsageTransfer, archive ...*macMergeArchive) {
	if dst == nil {
		return
	}
	var before usageAcc
	var base int64
	if len(archive) != 0 && archive[0] != nil {
		a := archive[0]
		base = a.MergedAt
		if old := a.ToBefore.CtlState; old != nil {
			before = old.Usage
			if before.HavePrev {
				base = before.PrevSampleNS / int64(time.Second)
			}
		}
	}
	subU64 := func(cur, delta uint64) uint64 {
		if cur >= delta {
			return cur - delta
		}
		return 0
	}
	// 换区时标签可变，换日后也可切回原标签。有实际起点时只按合并窗口核对。
	sameDay := dst.Usage.DayKey == tr.DayKey
	if tr.DayKey != "" && dst.Usage.DayWindow.First > 0 && len(archive) != 0 && archive[0] != nil {
		if src := archive[0].FromSnap.CtlState; src != nil {
			window := before.DayWindow.merged(src.Usage.DayWindow, rxTxPair{RX: before.DayBytes}, rxTxPair{RX: tr.DayBytes})
			if window.First > 0 {
				sameDay = window.First == dst.Usage.DayWindow.First
			}
		}
	}
	if tr.DayKey != "" && sameDay {
		dst.Usage.DayBytes = subU64(dst.Usage.DayBytes, tr.DayBytes)
		dst.Usage.DayWindow = before.DayWindow.restored(base, rxTxPair{RX: before.DayBytes}, rxTxPair{RX: dst.Usage.DayBytes})
	}
	// 旧归档没有转入标记。结算日改变后只在累计起点能证明尚未换月时扣回。
	containsTransfer := dst.Usage.ImportedMonth != nil
	if !tr.MonthTracked {
		containsTransfer = dst.Usage.MonthKey == tr.MonthKey ||
			len(archive) != 0 && archive[0] != nil && dst.Usage.MonthWindow.First > 0 && dst.Usage.MonthWindow.First <= archive[0].MergedAt
	}
	if tr.MonthKey != "" && containsTransfer {
		dst.Usage.ImportedMonth = before.ImportedMonth
		dst.Usage.MonthBytes = subU64(dst.Usage.MonthBytes, tr.MonthBytes)
		dst.Usage.MonthRx = subU64(dst.Usage.MonthRx, tr.MonthRx)
		dst.Usage.MonthTx = subU64(dst.Usage.MonthTx, tr.MonthTx)
		dst.Usage.MonthWindow = before.MonthWindow.restored(base, rxTxPair{before.MonthRx, before.MonthTx}, rxTxPair{dst.Usage.MonthRx, dst.Usage.MonthTx})
	}
	if tr.InheritedDay && dst.AlertedDay == firstNonEmptyStr(tr.AlertedDay, tr.DayKey) {
		dst.AlertedDay = ""
	}
	if tr.InheritedMonth && dst.AlertedMonth == firstNonEmptyStr(tr.AlertedMonth, tr.MonthKey) {
		dst.AlertedMonth = ""
	}
}

// macMergeAfterMerge 画像并入新 MAC; 与这两个 MAC 相关的建议清掉。
func (s *server) macMergeAfterMerge(from, to string) error {
	macMergeMu.Lock()
	defer macMergeMu.Unlock()
	f := loadMacMergeFile(s.hncDir)
	op, np := f.Profiles[from], f.Profiles[to]
	if op != nil && f.Observed[to] == nil {
		f.Observed[to] = &macProfile{}
	}
	switch {
	case op != nil && np == nil:
		cp := *op
		cp.New = false
		f.Profiles[to] = &cp
	case op != nil && np != nil:
		if op.FirstSeen > 0 && (np.FirstSeen == 0 || op.FirstSeen < np.FirstSeen) {
			np.FirstSeen = op.FirstSeen
		}
		fill := func(dst *string, v string) {
			if *dst == "" {
				*dst = v
			}
		}
		fill(&np.DHCPName, op.DHCPName)
		fill(&np.MDNSName, op.MDNSName)
		fill(&np.DHCPFP, op.DHCPFP)
		fill(&np.VendorClass, op.VendorClass)
		fill(&np.Type, op.Type)
		fill(&np.Brand, op.Brand)
		fill(&np.Model, op.Model)
		fill(&np.OS, op.OS)
		np.JA4 = mergeStrSet(append([]string(nil), op.JA4...), np.JA4, macMergeMaxJA4)
		np.Apps = mergeStrSet(append([]string(nil), op.Apps...), np.Apps, macMergeMaxApps)
		np.New = false // 已确认身份, 不再为它找候选
	}
	delete(f.Profiles, from)
	delete(f.Suggestions, to)
	delete(f.Suggestions, from)
	delete(f.MutexApart, macMutexApartKey(from, to))
	delete(f.Dismissed, macMergeDismissKey(to, from))
	delete(f.Dismissed, macMergeDismissKey(from, to))
	for mac, cs := range f.Suggestions {
		kept := cs[:0]
		for _, c := range cs {
			if c.OldMAC != from && c.OldMAC != to {
				kept = append(kept, c)
			}
		}
		if len(kept) == 0 {
			delete(f.Suggestions, mac)
		} else {
			f.Suggestions[mac] = kept
		}
	}
	return saveMacMergeFile(s.hncDir, f)
}

// ─── 合并归档快照 & 无损秒拆 (device_unmerge / 旧 MAC 重连自动秒拆) ──────────

type macRuleSnap struct {
	Exists   bool   `json:"exists"`
	Limit    bool   `json:"limit,omitempty"`
	DownKbit int    `json:"down_kbit,omitempty"`
	UpKbit   int    `json:"up_kbit,omitempty"`
	Delay    bool   `json:"delay,omitempty"`
	DelayMs  int    `json:"delay_ms,omitempty"`
	JitterMs int    `json:"jitter_ms,omitempty"`
	Loss     string `json:"loss,omitempty"`
	SQM      bool   `json:"sqm,omitempty"`
	WL       bool   `json:"wl,omitempty"`
	BL       bool   `json:"bl,omitempty"`
	AppQos   bool   `json:"app_qos,omitempty"`
}

type macDeviceSnap struct {
	Rule           macRuleSnap            `json:"rule"`
	DeviceName     string                 `json:"device_name,omitempty"`
	IdentOverride  map[string]interface{} `json:"ident_override,omitempty"`
	AppLimits      []AppLimitItem         `json:"app_limits,omitempty"`
	TimeLimits     []appTimeLimit         `json:"time_limits,omitempty"`
	CategoryBlocks []categoryBlock        `json:"category_blocks,omitempty"`
	ConnBlocks     []connBlock            `json:"conn_blocks,omitempty"`
	LimitPolicy    *devicePolicy          `json:"limit_policy,omitempty"`
	CtlState       *ctlDevState           `json:"ctl_state,omitempty"`
	EncdnsPolicy   string                 `json:"encdns_policy,omitempty"`
	KnownExisted   bool                   `json:"known_existed,omitempty"`
	KnownFirstSeen int64                  `json:"known_first_seen,omitempty"`
	KnownMarkedAt  int64                  `json:"known_marked_at,omitempty"`
	Profile        *macProfile            `json:"profile,omitempty"`
}

type macUsageTransfer struct {
	AlertedDay     string `json:"alerted_day,omitempty"`
	AlertedMonth   string `json:"alerted_month,omitempty"`
	DayKey         string `json:"day_key,omitempty"`
	DayBytes       uint64 `json:"day_bytes,omitempty"`
	MonthKey       string `json:"month_key,omitempty"`
	MonthTracked   bool   `json:"month_tracked,omitempty"`
	MonthBytes     uint64 `json:"month_bytes,omitempty"`
	MonthRx        uint64 `json:"month_rx,omitempty"`
	MonthTx        uint64 `json:"month_tx,omitempty"`
	InheritedDay   bool   `json:"inherited_day,omitempty"`
	InheritedMonth bool   `json:"inherited_month,omitempty"`
}

type macMergeArchive struct {
	// 仅供这一次预演和提交核实。归档里的 CtlState 已结算到同一读数。
	resume           bool
	priorUsage       *usageAcc
	priorTargetUsage *usageAcc
	sourceBaseline   *ctlDevState
	activeAliases    map[string]string

	AutoTarget          string           `json:"auto_target,omitempty"`
	ManualReview        bool             `json:"manual_review,omitempty"`
	RedirectedAliases   []string         `json:"redirected_aliases,omitempty"`
	FromMAC             string           `json:"from_mac"`
	ToMAC               string           `json:"to_mac"`
	FromName            string           `json:"from_name,omitempty"`
	ToName              string           `json:"to_name,omitempty"`
	MergedAt            int64            `json:"merged_at"`
	OldInDevicesAtMerge bool             `json:"old_in_devices_at_merge"`
	OldLastSeenAtMerge  int64            `json:"old_last_seen_at_merge,omitempty"`
	OldBytesAtMerge     int64            `json:"old_bytes_at_merge,omitempty"`
	FromSnap            macDeviceSnap    `json:"from_snap"`
	ToBefore            macDeviceSnap    `json:"to_before"`
	UsageTransferred    macUsageTransfer `json:"usage_transferred"`
}

type macMergeArchiveFile struct {
	Version  int                `json:"version"`
	Archives []*macMergeArchive `json:"archives"`
}

type unmergeResult struct {
	Restored       []string
	Warnings       []string
	LegacyFallback bool
}

func macMergeArchivesPath(hncDir string) string {
	return filepath.Join(hncDir, macMergeArchivesRelPath)
}

func ruleStateToSnap(want, obs ruleState) macRuleSnap {
	loss := want.loss
	if !want.delay {
		loss = "0"
	}
	return macRuleSnap{
		Exists:   obs.exists,
		Limit:    want.limit,
		DownKbit: want.down,
		UpKbit:   want.up,
		Delay:    want.delay,
		DelayMs:  want.delayMs,
		JitterMs: want.jitterMs,
		Loss:     loss,
		SQM:      want.sqm,
		WL:       want.wl,
		BL:       want.bl,
		AppQos:   want.appQos,
	}
}

func snapToRuleState(s macRuleSnap) ruleState {
	loss := s.Loss
	if loss == "" || !s.Delay {
		loss = "0"
	}
	return ruleState{
		exists:   s.Exists,
		limit:    s.Limit && (s.DownKbit > 0 || s.UpKbit > 0),
		down:     s.DownKbit,
		up:       s.UpKbit,
		delay:    s.Delay,
		delayMs:  s.DelayMs,
		jitterMs: s.JitterMs,
		loss:     loss,
		sqm:      s.SQM,
		wl:       s.WL,
		bl:       s.BL,
		appQos:   s.AppQos,
	}
}

func cloneCtlDevState(st *ctlDevState) *ctlDevState {
	if st == nil {
		return nil
	}
	cp := *st
	return &cp
}

func cloneMacProfile(p *macProfile) *macProfile {
	if p == nil {
		return nil
	}
	cp := *p
	cp.JA4 = append([]string(nil), p.JA4...)
	cp.Apps = append([]string(nil), p.Apps...)
	return &cp
}

// 老版本没有独立观测记录。只能认领与来源不同的字段及更新的活动时间。
func distinctTargetProfile(current, source *macProfile) *macProfile {
	if current == nil || source == nil {
		return current
	}
	p := cloneMacProfile(current)
	for field, old := range map[*string]string{
		&p.DHCPName: source.DHCPName, &p.MDNSName: source.MDNSName, &p.DHCPFP: source.DHCPFP, &p.VendorClass: source.VendorClass,
		&p.Type: source.Type, &p.Brand: source.Brand, &p.Model: source.Model, &p.OS: source.OS,
	} {
		if *field == old {
			*field = ""
		}
	}
	p.Apps = slices.DeleteFunc(p.Apps, func(v string) bool { return slices.Contains(source.Apps, v) })
	p.JA4 = slices.DeleteFunc(p.JA4, func(v string) bool { return slices.Contains(source.JA4, v) })
	if len(p.Apps) == 0 {
		p.Apps = nil
	}
	if len(p.JA4) == 0 {
		p.JA4 = nil
	}
	if p.LastSeen <= source.LastSeen {
		p.LastSeen = 0
	}
	if p.FirstSeen == source.FirstSeen {
		p.FirstSeen = p.LastSeen
	}
	return p
}

func (f *macMergeFile) restoreMergeProfiles(a *macMergeArchive) {
	from, to := a.FromMAC, a.ToMAC
	if a.FromSnap.Profile == nil {
		return // 没有迁入画像，保留目标后来获得的信号。
	}
	f.Profiles[from] = cloneMacProfile(a.FromSnap.Profile)
	before := cloneMacProfile(a.ToBefore.Profile)
	own := f.Observed[to]
	if before == nil {
		if own == nil {
			own = distinctTargetProfile(f.Profiles[to], a.FromSnap.Profile)
		}
		if own == nil || reflect.DeepEqual(*own, macProfile{}) {
			delete(f.Profiles, to)
		} else {
			f.Profiles[to] = own
		}
		return
	}
	if own != nil {
		// 目标原有信号与后续独立观测都应保留。
		before.applyObs(&macObs{lastSeen: own.LastSeen, dhcpName: own.DHCPName, mdnsName: own.MDNSName,
			dhcpFP: own.DHCPFP, vendorClass: own.VendorClass, typ: own.Type, brand: own.Brand, model: own.Model, os: own.OS,
			ja4: own.JA4, apps: own.Apps})
	}
	f.Profiles[to] = before
}

func cloneIdentMap(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		return nil
	}
	cp := make(map[string]interface{}, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

// 旧版调用只查询一个标记。迁移准备阶段必须经 KnownDevices 检查整个账本。
func readKnownDeviceSnap(dir, mac string) (bool, int64, int64) {
	known, err := alert.KnownDevices(alert.NewConfig(dir))
	if err != nil {
		return false, 0, 0
	}
	e, ok := known[mac]
	return ok, e.FirstSeen, e.MarkedKnownAt
}

func restoreKnownDevicesAfterUnmerge(hncDir, from string, fromSnap macDeviceSnap, to string, toBefore macDeviceSnap) error {
	cfg := alert.NewConfig(hncDir)
	if _, err := os.Lstat(cfg.KnownDevicesPath); os.IsNotExist(err) && !fromSnap.KnownExisted && !toBefore.KnownExisted {
		return nil
	}
	record := func(snap macDeviceSnap) *alert.KnownDevice {
		if !snap.KnownExisted {
			return nil
		}
		return &alert.KnownDevice{FirstSeen: snap.KnownFirstSeen, MarkedKnownAt: snap.KnownMarkedAt}
	}
	return alert.RestoreKnown(cfg, map[string]*alert.KnownDevice{from: record(fromSnap), to: record(toBefore)})
}

// 采集双方完整快照和旧 MAC 水位。配置按预检时的版本归档，控制器用量在执行前再取一次。
func (s *server) buildMergeArchiveBeforeCommit(source, target mergeEndpoint, in *mergeConfigInputs, apps AppLimitFile, now time.Time) *macMergeArchive {
	h := s.hncDir
	from, to := source.mac, target.mac
	snapFor := func(e mergeEndpoint) macDeviceSnap {
		sn := mergeDeviceSettings(e.mac, e.manual, e.observed, in.names, in.idents, apps, in.src.apps, in.src.blocks, in.enc, e.policy)
		known, ok := in.known[e.mac]
		sn.KnownExisted, sn.KnownFirstSeen, sn.KnownMarkedAt = ok, known.FirstSeen, known.MarkedKnownAt
		return sn
	}
	a := &macMergeArchive{
		FromMAC:  from,
		ToMAC:    to,
		FromSnap: snapFor(source),
		ToBefore: snapFor(target),
		MergedAt: now.Unix(),
	}
	devs, info := policyDeviceSnapshot(h, nil)
	if c := s.limitCtl; c != nil {
		c.mu.Lock()
		a.FromSnap.CtlState = cloneCtlDevState(c.st.Devices[from])
		a.ToBefore.CtlState = cloneCtlDevState(c.st.Devices[to])
		billingDay := c.st.BillingDay
		c.mu.Unlock()
		if billingDay == 0 && devs != nil {
			billingDay = c.readBillingDay()
		}
		if billingDay > 0 && devs != nil {
			a.settleSourceCounter(c.deviceObservations(devs, info, now), now, billingDay)
		}
	}
	macMergeMu.Lock()
	mf := loadMacMergeFile(h)
	a.FromSnap.Profile = cloneMacProfile(mf.Profiles[from])
	a.ToBefore.Profile = cloneMacProfile(mf.Profiles[to])
	a.FromName = macDisplayName(in.names, mf, from)
	a.ToName = macDisplayName(in.names, mf, to)
	macMergeMu.Unlock()

	if old, _ := devs[from].(map[string]any); old != nil {
		a.OldInDevicesAtMerge = true
		a.OldLastSeenAtMerge, _ = toInt64(old["last_seen"])
		rx, _ := toInt64(old["rx_bytes"])
		tx, _ := toInt64(old["tx_bytes"])
		a.OldBytesAtMerge = max(rx, 0) + max(tx, 0)
	}
	return a
}

// 预演只推进用量副本。指纹在迁移后生成，预检只计入字段名和固定长度，不写占位值。
func (f *macMergeArchiveFile) previewMerge(a *macMergeArchive, aliases map[string]string) error {
	a.activeAliases = aliases
	for mac, target := range aliases {
		if target == a.FromMAC {
			a.RedirectedAliases = append(a.RedirectedAliases, mac)
		}
	}
	sort.Strings(a.RedirectedAliases)
	dst := cloneCtlDevState(a.ToBefore.CtlState)
	if dst == nil {
		dst = &ctlDevState{}
	}
	a.UsageTransferred = mergeCtlUsageWithTransfer(dst, a.FromSnap.CtlState)
	f.stage(a)
	f.Archives = pruneMacMergeArchivesList(f.Archives, aliases, a.MergedAt)
	_, err := f.encode(len(`,"auto_target":""`) + len(filterDigest()))
	return err
}

// 归档顺序即提交顺序，同秒合并或校时回拨也不能按时间戳重排。
// 重定向会延续旧别名的有效期，恢复链上的原始归档跟随来源别名，不单独过期。
func pruneMacMergeArchivesList(list []*macMergeArchive, aliases map[string]string, now int64) []*macMergeArchive {
	kept := make([]*macMergeArchive, 0, len(list))
	unbound := 0
	for i := len(list) - 1; i >= 0; i-- {
		a := list[i]
		if a == nil || !validMAC(a.FromMAC) || !validMAC(a.ToMAC) || a.FromMAC == a.ToMAC {
			continue
		}
		if aliases[a.FromMAC] == "" {
			if unbound >= macMergeArchiveMax || now > 0 && a.MergedAt > 0 && now-a.MergedAt > macMergeArchiveTTL {
				continue
			}
			unbound++
		}
		kept = append(kept, a)
	}
	slices.Reverse(kept)
	return kept
}

func (f *macMergeArchiveFile) stage(arch *macMergeArchive) {
	kept := f.Archives[:0]
	for _, a := range f.Archives {
		if a.FromMAC != arch.FromMAC {
			kept = append(kept, a)
		}
	}
	f.Archives = append(kept, arch)
}

func (f *macMergeArchiveFile) encode(reserve int) ([]byte, error) {
	b, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(b)+reserve > mergeSnapshotMax {
		return nil, errors.New("设备归档超出容量，请先拆分不再使用的绑定")
	}
	return b, nil
}

// 每笔都保存了目标当时的完整设置。较早的快照只能在后续合并撤销后使用。
func (f *macMergeArchiveFile) latestSources(aliases map[string]string) map[string]string {
	latest := make(map[string]string)
	for _, a := range f.Archives {
		if aliases[a.FromMAC] == a.ToMAC && aliases[a.ToMAC] == "" {
			latest[a.ToMAC] = a.FromMAC
		}
	}
	return latest
}

func loadMacMergeArchivesUnlocked(hncDir string, now int64) *macMergeArchiveFile {
	f, err := checkedArchiveFileUnlocked(hncDir, now)
	if err != nil {
		return &macMergeArchiveFile{Version: 1}
	}
	return f
}

func loadMacMergeArchives(hncDir string) *macMergeArchiveFile {
	macArchiveMu.Lock()
	defer macArchiveMu.Unlock()
	return loadMacMergeArchivesUnlocked(hncDir, time.Now().Unix())
}

func saveMacMergeArchivesUnlocked(hncDir string, f *macMergeArchiveFile, now int64) error {
	f.Version = 1
	aliases, _, err := checkedAliases(hncDir, now)
	if err != nil {
		return err
	}
	f.Archives = pruneMacMergeArchivesList(f.Archives, aliases, now)
	b, err := f.encode(0)
	if err != nil {
		return err
	}
	if err := writeFileAtomicWithPerm(macMergeArchivesPath(hncDir), b, 0600); err != nil {
		return err
	}
	got, _, err := readBackupRegular(macMergeArchivesPath(hncDir), mergeSnapshotMax)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(got, b) {
		return errors.New("设备归档写入后不一致")
	}
	_, err = checkedArchiveFileUnlocked(hncDir, now)
	return err
}

func upsertMacMergeArchive(hncDir string, arch *macMergeArchive, now int64) error {
	_, err := stageMergeArchive(hncDir, arch, now)
	return err
}

func stageMergeArchive(hncDir string, arch *macMergeArchive, now int64) (fileSnap, error) {
	if arch == nil {
		return fileSnap{}, errors.New("缺少合并快照")
	}
	macArchiveMu.Lock()
	defer macArchiveMu.Unlock()
	f, err := checkedArchiveFileUnlocked(hncDir, now)
	if err != nil {
		return fileSnap{}, err
	}
	snap, err := mergeSnapshot(macMergeArchivesPath(hncDir))
	if err != nil {
		return fileSnap{}, err
	}
	f.stage(arch)
	if err = saveMacMergeArchivesUnlocked(hncDir, f, now); err != nil {
		return snap, err
	}
	if arch.MergedAt > 0 && now-arch.MergedAt <= macMergeArchiveTTL && findArchiveInSlice(f.Archives, arch.FromMAC, arch.ToMAC) == nil {
		return snap, errors.New("设备归档已被裁剪")
	}
	return snap, nil
}

func removeMacMergeArchive(hncDir, from, to string, now int64) error {
	macArchiveMu.Lock()
	defer macArchiveMu.Unlock()
	f, err := checkedArchiveFileUnlocked(hncDir, now)
	if err != nil {
		return err
	}
	kept := f.Archives[:0]
	for _, a := range f.Archives {
		if a.FromMAC != from || a.ToMAC != to {
			kept = append(kept, a)
		}
	}
	if len(kept) == len(f.Archives) {
		return nil
	}
	f.Archives = kept
	return saveMacMergeArchivesUnlocked(hncDir, f, now)
}

func findArchiveInSlice(list []*macMergeArchive, from, to string) *macMergeArchive {
	for i := len(list) - 1; i >= 0; i-- {
		if a := list[i]; a != nil && a.FromMAC == from && (to == "" || a.ToMAC == to) {
			return a
		}
	}
	return nil
}

func findMacMergeArchive(hncDir, from, to string, now int64) *macMergeArchive {
	macArchiveMu.Lock()
	defer macArchiveMu.Unlock()
	f := loadMacMergeArchivesUnlocked(hncDir, now)
	return findArchiveInSlice(f.Archives, from, to)
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func actionDeviceUnmerge(s *server, p map[string]string) actionResp {
	from := normalizeMAC(firstNonEmptyStr(p["from_mac"], p["old_mac"]))
	to := normalizeMAC(firstNonEmptyStr(p["to_mac"], p["new_mac"]))
	if from == "" && firstNonEmptyStr(p["from_mac"], p["old_mac"]) != "" || to == "" && firstNonEmptyStr(p["to_mac"], p["new_mac"]) != "" {
		return mergeFailed("bad params", "拆分的设备地址无效", nil)
	}
	aliases, _, aliasErr := checkedAliases(s.hncDir, time.Now().Unix())
	if aliasErr != nil {
		return mergeFailed("read failed", aliasErr.Error(), nil)
	}
	if from == "" && to == "" {
		if m := normalizeMAC(p["mac"]); m != "" {
			if _, isFrom := aliases[m]; isFrom {
				from = m
			} else {
				to = m
			}
		}
	}
	if from != "" && to == "" {
		if rawTo, ok := aliases[from]; ok {
			to = resolveMACAlias(aliases, rawTo)
		} else if arch := findMacMergeArchive(s.hncDir, from, "", time.Now().Unix()); arch != nil {
			to = arch.ToMAC
		}
	} else if from == "" && to != "" {
		history, err := checkedArchives(s.hncDir, time.Now().Unix())
		if err != nil {
			return mergeFailed("read failed", err.Error(), nil)
		}
		from = history.latestSources(aliases)[to]
		if from == "" {
			// 旧版无快照。保留按地址顺序选择的兼容行为。
			for oldMAC, rawTo := range aliases {
				if resolveMACAlias(aliases, rawTo) == to && (from == "" || oldMAC < from) {
					from = oldMAC
				}
			}
		}
	}
	if from == "" || to == "" {
		return actionResp{OK: false, Error: "bad params", Detail: "from_mac / to_mac 必须是有效的已合并 MAC"}
	}
	if from == to {
		return actionResp{OK: false, Error: "bad params", Detail: "from_mac 与 to_mac 相同"}
	}
	if isSimMACPrefix(from) || isSimMACPrefix(to) {
		return actionResp{OK: false, Error: "bad params", Detail: "模拟设备(02:5e:00)不能参与拆分"}
	}
	if isProtectedMAC(s.hncDir, from) || isProtectedMAC(s.hncDir, to) {
		return actionResp{OK: false, Error: "protected mac", Detail: "cannot unmerge host/broadcast/null mac"}
	}
	res, err := s.deviceUnmerge(from, to, false, time.Now())
	if err != nil {
		var me *mergeErr
		var warnings []string
		if res != nil {
			warnings = res.Warnings
		}
		if errors.As(err, &me) {
			return mergeFailed(me.code, me.detail, warnings)
		}
		return mergeFailed("unmerge failed", err.Error(), warnings)
	}
	var detail string
	if res.LegacyFallback {
		detail = "已解除旧版合并别名 " + from + " → " + to + " 并写入双端互斥锁(历史旧别名无归档快照, 保持现有规则不变)"
	} else {
		detail = "已拆分 " + from + " 与 " + to + "，已还原 " + strings.Join(res.Restored, ",")
	}
	if len(res.Warnings) > 0 {
		detail += "。仍有步骤待核验 " + strings.Join(res.Warnings, " | ")
	}
	return mergeCommitted(detail, res.Warnings)
}

// deviceUnmerge 调用方持 s.actionMu:
//   - 若存在 mac_merge_archives.json 快照: 还原 to 至 ToBefore(安全扣回 UsageTransferred), 完整恢复 from 至 FromSnap;
//   - 若为无快照历史旧别名: 优雅降级解绑;
//   - 统一移除 mac_aliases.json 别名、清理 rmac_guard_state.json AutoInherited[to]、写入 MutexApart 与双向 Dismissed。
func (s *server) deviceUnmerge(from, to string, auto bool, now time.Time) (*unmergeResult, error) {
	h := s.hncDir
	ops := macMergeOpsFor(s)
	binding, err := s.checkUnmergeBinding(from, to, auto, now.Unix())
	if err != nil {
		return nil, err
	}
	to = binding.to
	a := binding.archive
	res := &unmergeResult{LegacyFallback: a == nil}
	var restored []string
	if a != nil && !a.resume {
		// 所有规则、文件和队列都要先读完并通过校验，再向任一设备写入。
		states, err := readRuleStates(h)
		if err != nil {
			return nil, &mergeErr{"read failed", err.Error()}
		}
		in, err := s.mergeConfigSnapshot()
		if err != nil {
			return nil, &mergeErr{"read failed", err.Error()}
		}
		apps, err := readRestoreAppLimits(h)
		if err != nil {
			return nil, &mergeErr{"read failed", err.Error()}
		}
		next := unmergedAppLimits(apps, a)
		source := mergeEndpoint{mac: from, observed: states[from], manual: snapToRuleState(a.FromSnap.Rule)}
		target := mergeEndpoint{mac: to, observed: states[to], manual: snapToRuleState(a.ToBefore.Rule)}
		if err := checkMergeQueues(next, states, from, to, source.manual, target.manual); err != nil {
			return nil, &mergeErr{"conflict", err.Error()}
		}
		// 先恢复旧设备，失败时目标仍保有继承规则。
		if err := source.restoreRule(h, ops, &res.Warnings); err != nil {
			res.warn("恢复原设备规则失败: %v", err)
			return res, &mergeErr{"unmerge failed", "旧设备恢复未完成，已保留绑定和归档"}
		}
		if err := target.restoreRule(h, ops, &res.Warnings); err != nil {
			res.warn("恢复目标设备规则失败: %v", err)
			return res, &mergeErr{"unmerge failed", "目标恢复未完成，已保留绑定和归档"}
		}

		// 拆分时各配置尽量恢复。写入未完成则不移交账本，保留别名和归档供重试。
		writes := unmergeWrites{result: res, restored: []string{"rules"}}
		writes.restoreIdentity(h, &in, a)
		writes.restoreAppLimits(h, ops, a, apps, next)
		writes.restoreFilters(h, ops, &in.src, a)
		writes.restoreEncdns(s, &in, a, now)
		if !writes.incomplete {
			writes.record("known_devices", restoreKnownDevicesAfterUnmerge(h, from, a.FromSnap, to, a.ToBefore))
		}
		if writes.incomplete {
			return res, &mergeErr{"unmerge failed", "拆分写入未完成，已保留绑定和归档"}
		}
		restored = writes.restored
	}

	// 有归档时同步移交账本。旧版只有别名的记录也走同一解绑与防反弹路径。
	if err := s.commitMergeLedger(a, now, true, func() error {
		if macMergeFailStep == "unmerge_alias" {
			return errors.New("injected alias failure")
		}
		return releaseMergedAlias(h, from, to, a, now.Unix())
	}); err != nil {
		res.warn("mac_aliases: %v", err)
		return res, &mergeErr{"unmerge failed", "解除绑定失败，已保留归档"}
	}
	restored = append(restored, "mac_aliases")
	if a != nil {
		if s.limitCtl != nil {
			restored = append(restored, "limit_policies", "limit_ctl_state")
		}
		if err := removeMacMergeArchive(h, from, to, now.Unix()); err != nil {
			res.warn("mac_merge_archives: %v", err)
		}
	}
	if err := binding.clearInheritance(h); err != nil {
		res.warn("%v", err)
	}
	if err := binding.restoreProfiles(h, now.Unix()); err != nil {
		res.warn("mac_merge_suggestions: %v", err)
	} else {
		restored = append(restored, "mac_merge_suggestions")
	}
	invalidateMergeUsage()
	res.Restored = restored
	sort.Strings(res.Restored)
	auditLog(h, macMergeAuditTID, "device_unmerge", map[string]string{
		"from_mac": from, "to_mac": to, "auto": strconv.FormatBool(auto),
		"legacy": strconv.FormatBool(res.LegacyFallback), "restored": strings.Join(res.Restored, ","),
	}, map[bool]string{true: "ok", false: "partial"}[len(res.Warnings) == 0], strings.Join(res.Warnings, " | "))
	return res, nil
}

func (r *unmergeResult) warn(format string, args ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
}

type unmergeBinding struct {
	from, to     string
	archive      *macMergeArchive
	keepObserved bool
}

func (s *server) checkUnmergeBinding(from, to string, auto bool, nowU int64) (*unmergeBinding, error) {
	h := s.hncDir
	aliases, _, err := checkedAliases(h, nowU)
	if err != nil {
		return nil, &mergeErr{"read failed", err.Error()}
	}
	if aliases[from] == "" {
		return nil, &mergeErr{"not merged", "设备当前未处于已合并状态"}
	}
	actual := resolveMACAlias(aliases, from)
	if to == "" {
		to = actual
	}
	if actual != to {
		return nil, &mergeErr{"conflict", "当前绑定与拆分目标不一致，已保留原绑定"}
	}
	if !canMigrateMACs(h, from, to) {
		return nil, &mergeErr{"bad params", "不允许拆分这两台设备"}
	}
	macMergeMu.Lock()
	prevErr := loadMacMergeFile(h).readErr
	macMergeMu.Unlock()
	if prevErr != nil {
		return nil, &mergeErr{"read failed", prevErr.Error()}
	}
	history, err := checkedArchives(h, nowU)
	if err != nil {
		return nil, &mergeErr{"read failed", err.Error()}
	}
	if latest := history.latestSources(aliases)[to]; latest != "" && latest != from {
		return nil, &mergeErr{"conflict", fmt.Sprintf("同一目标须按合并的逆序拆分，请先拆分 %s → %s", latest, to)}
	}
	arch := findArchiveInSlice(history.Archives, from, "")
	if arch != nil && arch.ToMAC != to {
		return nil, &mergeErr{"conflict", "归档属于另一设备，请先拆分最近的合并"}
	}

	if auto {
		if arch == nil || arch.ManualReview || arch.AutoTarget == "" {
			return nil, errMergeReview
		}
		observed, err := s.mergeFingerprint(arch, false)
		if err != nil || observed != arch.AutoTarget {
			return nil, errMergeReview
		}
	}

	resume, err := s.mergeLedgerApplied(arch, from, to, true, nowU)
	if err != nil {
		return nil, err
	}
	// 拆分前仍按原绑定核对两端历史。保留副本，后面的解绑预演不影响这份归属。
	if arch != nil {
		arch.resume = resume
		arch.activeAliases = cloneAliasMap(aliases)
	}
	delete(aliases, from)
	return &unmergeBinding{from: from, to: to, archive: arch, keepObserved: history.latestSources(aliases)[to] != ""}, nil
}

func (binding *unmergeBinding) clearInheritance(h string) error {
	from, to := binding.from, binding.to
	rmacMu.Lock()
	defer rmacMu.Unlock()
	st := loadRMACState(h)
	if st.readErr != nil {
		return errors.New("自动继承记录损坏，未清理")
	} else if rec, ok := st.AutoInherited[to]; ok && (rec.OldMAC == "" || rec.OldMAC == from) {
		delete(st.AutoInherited, to)
		if err := saveRMACState(h, st); err != nil {
			return errors.New("自动继承记录清理失败")
		}
	}
	return nil
}

// 恢复画像并写入 MutexApart 和双向 Dismissed，防止重连后立刻再次合并。
func (binding *unmergeBinding) restoreProfiles(h string, nowU int64) error {
	from, to, arch := binding.from, binding.to, binding.archive
	macMergeMu.Lock()
	defer macMergeMu.Unlock()
	f := loadMacMergeFile(h)
	if arch != nil {
		f.restoreMergeProfiles(arch)
	}
	if !binding.keepObserved {
		delete(f.Observed, to)
	}
	if k := macMutexApartKey(from, to); k != "" {
		f.MutexApart[k] = nowU
		pruneMutexApartMap(f.MutexApart, nowU)
	}
	f.Dismissed[macMergeDismissKey(to, from)] = nowU
	f.Dismissed[macMergeDismissKey(from, to)] = nowU
	for mac, cs := range f.Suggestions {
		kept := cs[:0]
		for _, c := range cs {
			// 原本没有画像的目标可能曾凭迁入信号成为其他设备的候选，不能继续展示这份旧评分。
			if arch != nil && arch.ToBefore.Profile == nil && arch.FromSnap.Profile != nil && c.OldMAC == to {
				continue
			}
			if (mac == to && c.OldMAC == from) || (mac == from && c.OldMAC == to) {
				continue
			}
			kept = append(kept, c)
		}
		if len(kept) == 0 {
			delete(f.Suggestions, mac)
		} else {
			f.Suggestions[mac] = kept
		}
	}

	return saveMacMergeFile(h, f)
}
